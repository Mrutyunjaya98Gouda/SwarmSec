/**
 * Host-Blind Internet Relay Host Controller (Main Process).
 *
 * Connects OUTBOUND over CA-verified `wss://` to a public SwarmSec relay server so
 * a user behind any WiFi/NAT can host a session with zero router port-forwarding.
 *
 * Security invariants:
 * - Invite secret and group AES-256-GCM key NEVER leave the host in plaintext.
 * - Host binds its Ed25519 identity key to the room and signs every X25519 peer
 *   handshake so a malicious relay cannot MitM key exchange.
 * - On peer leave/timeout, Host rotates `groupKeyEpoch` and distributes the fresh
 *   32-byte group key individually over each remaining peer's pairwise X25519 channel.
 */

import crypto from "node:crypto";
import { WebSocket } from "ws";
import type { ConnectionState, HostSessionInfo } from "../shared/events";
import { sha256Hex } from "../shared/hash";
import { derivePeerId, formatPublicKeyFingerprint } from "../shared/identity";
import {
  formatInternetInviteToken,
  HEARTBEAT_INTERVAL_MS,
  HEARTBEAT_TIMEOUT_MS,
  hexDigestToBase64Url,
  joinProof,
  MAX_DIRECT_MESH_PEERS,
  MAX_FAILED_JOINS_PER_MINUTE,
  MAX_SESSION_PEERS,
  MAX_SIGNALING_MESSAGE_BYTES,
  isPeerToPeer,
  parseInternetInviteToken,
  reconnectDelayMs,
  PROTOCOL_VERSION,
  SignalingMessageSchema,
  type SessionPeer,
  type SignalingMessage,
} from "../shared/protocol";
import type {
  JoinerCredentialVerifier,
  PeerRegistrarStatus,
  RegistrarCredential,
} from "../shared/registrar";
import {
  normalizeRelayWssUrl,
  parseRelayWireMessage,
  RELAY_PROTOCOL_VERSION,
  type E2eeAuthOkMessage,
  type GroupKeyUpdateMessage,
  type RelayWireMessage,
} from "../shared/relayProtocol";
import {
  decryptFramePayload,
  derivePairwiseKey,
  encryptFramePayload,
  generateGroupKey,
  generateX25519KeyPair,
  type X25519KeyPair,
} from "./e2ee";
import { verifyCanonicalSignature, type IdentityKeyStore } from "./keyStore";
import { createLogger } from "./logger";
import { generateInviteSecret } from "./signalingServer";

const logger = createLogger("RelayHost");

const AUTH_TIMEOUT_MS = 10_000;

interface PendingJoiner {
  peerId: string;
  peerX25519PubB64: string;
  pairwiseKey: Buffer;
  nonce: string;
  authTimer: ReturnType<typeof setTimeout>;
}

interface AdmittedPeer {
  peer: SessionPeer;
  pairwiseKey: Buffer;
  lastHeartbeatMs: number;
}

export interface InternetRelayHostCallbacks {
  onSignalingMessage: (msg: SignalingMessage) => void;
  onStateChange?: (state: ConnectionState, detail?: string) => void;
  verifyJoinerCredential?: JoinerCredentialVerifier;
}

export interface InternetRelayHostOptions {
  /** Test-only custom CA certificate for local wss://127.0.0.1 integration tests. */
  tlsCa?: string | Buffer;
  connectTimeoutMs?: number;
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export class InternetRelayHost {
  private readonly keyStore: IdentityKeyStore;
  private readonly callbacks: InternetRelayHostCallbacks;
  private readonly tlsCa?: string | Buffer;
  private readonly connectTimeoutMs: number;

  private ws: WebSocket | null = null;
  private running = false;
  private stopping = false;

  private relayUrl = "";
  private roomId = "";
  private sessionId = "";
  private inviteSecret = "";
  private inviteExpiresAtMs = 0;
  private inviteRevoked = false;
  private embedRelayUrlInInvite = true;

  private hostPeer!: SessionPeer;
  private hostKeyFingerprintHex = "";
  private hostKeyPinB64Url = "";
  private hostX25519!: X25519KeyPair;

  private groupKey!: Buffer;
  private groupKeyEpoch = 1;
  private previousGroupKey: { epoch: number; key: Buffer } | null = null;

  private pending = new Map<string, PendingJoiner>();
  private admitted = new Map<string, AdmittedPeer>();
  private failedAttemptsByPeer = new Map<string, number[]>();

  /** Who joined with the current invite. They may come back after it has expired. */
  private readonly members = new Set<string>();

  private lastHeardFromRelayMs = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;

  constructor(
    keyStore: IdentityKeyStore,
    callbacks: InternetRelayHostCallbacks,
    options: InternetRelayHostOptions = {}
  ) {
    this.keyStore = keyStore;
    this.callbacks = callbacks;
    this.tlsCa = options.tlsCa;
    this.connectTimeoutMs = options.connectTimeoutMs ?? 10_000;
  }

  /** Also true while the connection to the relay is being restored. */
  public isRunning(): boolean {
    return this.running;
  }

  public async start(options: {
    relayUrl: string;
    inviteTtlMinutes: number;
    embedRelayUrlInInvite?: boolean;
    hostRegistrarCredential?: RegistrarCredential;
    hostRegistrarStatus?: PeerRegistrarStatus;
  }): Promise<HostSessionInfo> {
    if (this.ws || this.running) {
      await this.stop("Restarting internet relay host session");
    }

    const normalizedUrl = normalizeRelayWssUrl(options.relayUrl);
    const identity = this.keyStore.getSummary();

    this.stopping = false;
    this.relayUrl = normalizedUrl;
    this.roomId = `room-${crypto.randomBytes(16).toString("hex")}`;
    this.sessionId = `sess-${crypto.randomBytes(8).toString("hex")}`;
    this.inviteSecret = generateInviteSecret();
    this.inviteExpiresAtMs = Date.now() + options.inviteTtlMinutes * 60_000;
    this.inviteRevoked = false;
    this.embedRelayUrlInInvite = options.embedRelayUrlInInvite ?? true;

    const nowIso = new Date().toISOString();
    this.hostPeer = {
      peerId: identity.peerId,
      publicKeyB64: identity.publicKeyB64,
      role: "host",
      joinedAt: nowIso,
      lastSeenAt: nowIso,
      ...(options.hostRegistrarCredential
        ? { registrarCredential: options.hostRegistrarCredential }
        : {}),
      ...(options.hostRegistrarStatus
        ? { registrarStatus: options.hostRegistrarStatus }
        : {}),
    };
    this.hostKeyFingerprintHex = sha256Hex(identity.publicKeyB64.trim());
    this.hostKeyPinB64Url = hexDigestToBase64Url(this.hostKeyFingerprintHex);
    this.hostX25519 = generateX25519KeyPair();
    this.groupKey = generateGroupKey();
    this.groupKeyEpoch = 1;
    this.previousGroupKey = null;

    this.clearPeerMaps();
    this.members.clear();
    await this.openRoom();
    this.running = true;

    // Notify local renderer of host identity & empty peer list
    this.callbacks.onSignalingMessage({
      v: PROTOCOL_VERSION,
      type: "auth_ok",
      sessionId: this.sessionId,
      hostPeerId: this.hostPeer.peerId,
      peers: [this.hostPeer],
      maxDirectMeshPeers: MAX_DIRECT_MESH_PEERS,
    });

    const inviteCode = this.buildInviteToken();
    logger.info("Host-Blind E2EE internet relay room active", {
      roomId: this.roomId,
      relayUrl: this.relayUrl,
      hostPeerId: this.hostPeer.peerId,
    });

    return {
      transport: "internet",
      sessionId: this.sessionId,
      port: 0,
      lanAddresses: [],
      roomId: this.roomId,
      relayUrl: this.relayUrl,
      inviteCode,
      inviteExpiresAt: new Date(this.inviteExpiresAtMs).toISOString(),
      hostPeerId: this.hostPeer.peerId,
      tlsFingerprint: formatPublicKeyFingerprint(this.hostPeer.publicKeyB64),
      transportSecurity: "wss-relay-e2ee",
    };
  }

  /** Opens the room under the same ID, so that the members get back in with their invite. */
  private async openRoom(): Promise<void> {
    const ws = new WebSocket(this.relayUrl, {
      handshakeTimeout: this.connectTimeoutMs,
      rejectUnauthorized: true,
      maxPayload: MAX_SIGNALING_MESSAGE_BYTES,
      ...(this.tlsCa ? { ca: this.tlsCa } : {}),
    });

    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        ws.terminate();
        reject(new Error(`Timed out connecting to internet relay at ${this.relayUrl}.`));
      }, this.connectTimeoutMs);

      const fail = (err: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try {
          ws.close();
        } catch {
          // ignore
        }
        reject(err);
      };

      ws.once("open", () => {
        const ts = new Date().toISOString();
        const createPayload = {
          type: "relay_create_room",
          roomId: this.roomId,
          hostPeerId: this.hostPeer.peerId,
          hostX25519PubB64: this.hostX25519.publicKeyB64,
          timestamp: ts,
        };
        const signature = this.keyStore.signCanonical(createPayload);
        const msg: RelayWireMessage = {
          v: RELAY_PROTOCOL_VERSION,
          type: "relay_create_room",
          roomId: this.roomId,
          hostPeerId: this.hostPeer.peerId,
          hostPublicKeyB64: this.hostPeer.publicKeyB64,
          hostX25519PubB64: this.hostX25519.publicKeyB64,
          timestamp: ts,
          signature,
        };
        ws.send(JSON.stringify(msg));
      });

      ws.on("message", (raw) => {
        this.lastHeardFromRelayMs = Date.now();
        const parsed = parseRelayWireMessage(raw as Buffer);
        if (!parsed.ok) return;
        const wire = parsed.data;

        if (!settled) {
          if (wire.type === "relay_room_created" && wire.roomId === this.roomId) {
            settled = true;
            clearTimeout(timer);
            resolve();
            return;
          }
          if (wire.type === "relay_error") {
            fail(new Error(`Relay rejected room creation (${wire.code}): ${wire.message}`));
            return;
          }
          return;
        }

        this.handleWireMessage(wire);
      });

      ws.on("error", (err) => {
        if (!settled) {
          fail(new Error(`Could not connect to internet relay (${this.relayUrl}): ${err.message}`));
        } else {
          logger.warn("Relay host socket error", { message: err.message });
        }
      });

      ws.once("close", (_code, reasonBuf) => {
        if (!settled) {
          const reason = reasonBuf.toString("utf8") || "Connection closed before room created";
          fail(new Error(`Internet relay closed during room setup: ${reason}`));
        } else if (this.ws === ws) {
          this.handleRelayLost();
        }
      });
    });

    if (this.stopping) {
      ws.terminate();
      throw new Error("The session was stopped.");
    }
    this.ws = ws;
    this.lastHeardFromRelayMs = Date.now();
    this.heartbeatTimer = setInterval(() => this.heartbeat(), HEARTBEAT_INTERVAL_MS);
    this.heartbeatTimer.unref();
  }

  private heartbeat(): void {
    if (Date.now() - this.lastHeardFromRelayMs > HEARTBEAT_TIMEOUT_MS) {
      logger.warn("The relay is silent");
      this.ws?.terminate(); // the "close" event starts the reconnection
      return;
    }
    this.sendWire({
      v: RELAY_PROTOCOL_VERSION,
      type: "relay_ping",
      timestamp: new Date().toISOString(),
    });
    this.sweepStalePeers();
  }

  public rotateInvite(inviteTtlMinutes: number): { inviteCode: string; inviteExpiresAt: string } {
    if (!this.isRunning()) {
      throw new Error("Internet relay host session is not running.");
    }
    this.members.clear();
    this.inviteSecret = generateInviteSecret();
    this.inviteExpiresAtMs = Date.now() + inviteTtlMinutes * 60_000;
    this.inviteRevoked = false;
    return {
      inviteCode: this.buildInviteToken(),
      inviteExpiresAt: new Date(this.inviteExpiresAtMs).toISOString(),
    };
  }

  /** Removes members that may no longer take part, such as revoked ones, and changes the key. */
  public removeMembers(mayStay: (peer: SessionPeer) => boolean): void {
    for (const [peerId, { peer }] of [...this.admitted]) {
      if (mayStay(peer)) continue;
      this.members.delete(peerId);
      this.evict(peerId, "Your credential is no longer valid.");
      this.handlePeerRemoved(peerId, "kicked");
    }
  }

  private evict(peerId: string, reason: string): void {
    this.sendWire({ v: RELAY_PROTOCOL_VERSION, type: "relay_evict_peer", roomId: this.roomId, peerId, reason });
  }

  public revokeInvite(): void {
    this.inviteRevoked = true;
  }

  public sendFromHost(msg: SignalingMessage): void {
    if (!this.isRunning()) return;

    if (msg.type === "rtc_offer" || msg.type === "rtc_answer" || msg.type === "rtc_ice") {
      const target = this.admitted.get(msg.toPeerId);
      if (!target) return;
      this.sendPairwiseEncrypted(target.peer.peerId, target.pairwiseKey, msg);
      return;
    }

    if (isPeerToPeer(msg) && (!msg.toPeerId || this.admitted.has(msg.toPeerId))) {
      this.sendGroupEncrypted(msg, msg.toPeerId);
    }
  }

  public async stop(reason = "Host stopped the session"): Promise<void> {
    this.stopping = true;
    this.running = false;

    this.stopTimers();

    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      try {
        this.sendGroupEncrypted({
          v: PROTOCOL_VERSION,
          type: "host_shutdown",
          reason,
          timestamp: new Date().toISOString(),
        });
        this.sendWire({
          v: RELAY_PROTOCOL_VERSION,
          type: "relay_close_room",
          roomId: this.roomId,
          reason,
        });
      } catch {
        // ignore best-effort shutdown frames
      }
    }

    const ws = this.ws;
    this.ws = null;
    if (ws) {
      await new Promise<void>((resolve) => {
        if (ws.readyState === WebSocket.CLOSED) {
          resolve();
          return;
        }
        const t = setTimeout(() => {
          try {
            ws.terminate();
          } catch {
            // ignore
          }
          resolve();
        }, 500);
        ws.once("close", () => {
          clearTimeout(t);
          resolve();
        });
        try {
          ws.close(1000, "Host stopped");
        } catch {
          clearTimeout(t);
          resolve();
        }
      });
    }

    this.clearPeerMaps();
    this.roomId = "";
    this.sessionId = "";
  }

  private buildInviteToken(): string {
    return formatInternetInviteToken({
      secret: this.inviteSecret,
      roomId: this.roomId,
      hostKeyPinB64Url: this.hostKeyPinB64Url,
      relayUrl: this.embedRelayUrlInInvite ? this.relayUrl : undefined,
    });
  }

  private clearPeerMaps(): void {
    for (const p of this.pending.values()) {
      clearTimeout(p.authTimer);
    }
    this.pending.clear();
    this.admitted.clear();
    this.failedAttemptsByPeer.clear();
  }

  private sendWire(msg: RelayWireMessage): void {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(msg));
    }
  }

  private sendPairwiseEncrypted(
    toPeerId: string,
    pairwiseKey: Buffer,
    payload: SignalingMessage | E2eeAuthOkMessage | GroupKeyUpdateMessage
  ): void {
    const aad = {
      roomId: this.roomId,
      fromPeerId: this.hostPeer.peerId,
      toPeerId,
      scope: "pairwise" as const,
      keyEpoch: 0,
    };
    const enc = encryptFramePayload(pairwiseKey, payload, aad);
    this.sendWire({
      v: RELAY_PROTOCOL_VERSION,
      type: "relay_encrypted_frame",
      roomId: this.roomId,
      fromPeerId: this.hostPeer.peerId,
      toPeerId,
      scope: "pairwise",
      keyEpoch: 0,
      ...enc,
    });
  }

  private sendGroupEncrypted(payload: SignalingMessage, toPeerId?: string): void {
    const aad = {
      roomId: this.roomId,
      fromPeerId: this.hostPeer.peerId,
      toPeerId: toPeerId ?? "*",
      scope: "group" as const,
      keyEpoch: this.groupKeyEpoch,
    };
    const enc = encryptFramePayload(this.groupKey, payload, aad);
    this.sendWire({
      v: RELAY_PROTOCOL_VERSION,
      type: "relay_encrypted_frame",
      roomId: this.roomId,
      fromPeerId: this.hostPeer.peerId,
      ...(toPeerId ? { toPeerId } : {}),
      scope: "group",
      keyEpoch: this.groupKeyEpoch,
      ...enc,
    });
  }

  private isRateLimited(peerId: string): boolean {
    const now = Date.now();
    const recent = (this.failedAttemptsByPeer.get(peerId) ?? []).filter((ts) => now - ts < 60_000);
    this.failedAttemptsByPeer.set(peerId, recent);
    return recent.length >= MAX_FAILED_JOINS_PER_MINUTE;
  }

  private recordFailedAttempt(peerId: string): void {
    const now = Date.now();
    const recent = (this.failedAttemptsByPeer.get(peerId) ?? []).filter((ts) => now - ts < 60_000);
    recent.push(now);
    this.failedAttemptsByPeer.set(peerId, recent);
  }

  private handleWireMessage(wire: RelayWireMessage): void {
    switch (wire.type) {
      case "relay_peer_connecting":
        this.handlePeerConnecting(wire.peerId, wire.peerX25519PubB64);
        return;

      case "relay_encrypted_frame":
        this.handleEncryptedFrame(wire);
        return;

      case "relay_peer_disconnected":
        this.handlePeerRemoved(wire.peerId, "disconnect");
        return;

      case "relay_error":
        logger.warn("Relay error received by host", { code: wire.code, message: wire.message });
        return;

      default:
        return;
    }
  }

  private handlePeerConnecting(peerId: string, peerX25519PubB64: string): void {
    if (peerId === this.hostPeer.peerId) return;

    let pairwiseKey: Buffer;
    try {
      pairwiseKey = derivePairwiseKey(
        this.hostX25519.privateKey,
        peerX25519PubB64,
        this.roomId,
        this.hostPeer.peerId,
        peerId
      );
    } catch {
      this.sendWire({
        v: RELAY_PROTOCOL_VERSION,
        type: "relay_evict_peer",
        roomId: this.roomId,
        peerId,
        reason: "Invalid X25519 public key",
      });
      return;
    }

    const existingPending = this.pending.get(peerId);
    if (existingPending) {
      clearTimeout(existingPending.authTimer);
    }

    const nonce = crypto.randomBytes(24).toString("base64url");
    const authTimer = setTimeout(() => {
      if (this.pending.has(peerId)) {
        this.pending.delete(peerId);
        this.sendWire({
          v: RELAY_PROTOCOL_VERSION,
          type: "relay_evict_peer",
          roomId: this.roomId,
          peerId,
          reason: "Authentication handshake timed out",
        });
      }
    }, AUTH_TIMEOUT_MS);

    this.pending.set(peerId, {
      peerId,
      peerX25519PubB64,
      pairwiseKey,
      nonce,
      authTimer,
    });

    const handshakePayload = {
      type: "relay_host_challenge",
      roomId: this.roomId,
      sessionId: this.sessionId,
      hostPeerId: this.hostPeer.peerId,
      hostPublicKeyB64: this.hostPeer.publicKeyB64,
      hostX25519PubB64: this.hostX25519.publicKeyB64,
      joinerPeerId: peerId,
      joinerX25519PubB64: peerX25519PubB64,
      nonce,
    };
    const handshakeSignature = this.keyStore.signCanonical(handshakePayload);

    const challengeMsg: SignalingMessage = {
      v: PROTOCOL_VERSION,
      type: "auth_challenge",
      nonce,
      sessionId: this.sessionId,
      hostPeerId: this.hostPeer.peerId,
      hostPublicKeyB64: this.hostPeer.publicKeyB64,
    };
    const enc = encryptFramePayload(pairwiseKey, challengeMsg, {
      roomId: this.roomId,
      fromPeerId: this.hostPeer.peerId,
      toPeerId: peerId,
      scope: "pairwise",
      keyEpoch: 0,
    });

    this.sendWire({
      v: RELAY_PROTOCOL_VERSION,
      type: "relay_host_challenge",
      roomId: this.roomId,
      toPeerId: peerId,
      hostPeerId: this.hostPeer.peerId,
      hostPublicKeyB64: this.hostPeer.publicKeyB64,
      hostX25519PubB64: this.hostX25519.publicKeyB64,
      sessionId: this.sessionId,
      nonce,
      handshakeSignature,
      ...enc,
    });
  }

  private handleEncryptedFrame(
    frame: Extract<RelayWireMessage, { type: "relay_encrypted_frame" }>
  ): void {
    if (frame.roomId !== this.roomId) return;

    // 1. Handshake auth_response from pending joiner
    const pendingEntry = this.pending.get(frame.fromPeerId);
    if (pendingEntry && frame.scope === "pairwise" && frame.toPeerId === this.hostPeer.peerId) {
      let plaintext: unknown;
      try {
        plaintext = decryptFramePayload(pendingEntry.pairwiseKey, frame, {
          roomId: this.roomId,
          fromPeerId: frame.fromPeerId,
          toPeerId: this.hostPeer.peerId,
          scope: "pairwise",
          keyEpoch: frame.keyEpoch,
        });
      } catch {
        this.rejectPending(pendingEntry, "INVALID_SIGNATURE", "Failed to decrypt handshake frame.");
        return;
      }

      const parsed = SignalingMessageSchema.safeParse(plaintext);
      if (!parsed.success || parsed.data.type !== "auth_response") {
        this.rejectPending(pendingEntry, "PROTOCOL_ERROR", "Expected auth_response.");
        return;
      }

      void this.verifyAndAdmitJoiner(pendingEntry, parsed.data);
      return;
    }

    // 2. Traffic from an already-admitted peer
    const peerEntry = this.admitted.get(frame.fromPeerId);
    if (!peerEntry) return;

    let key: Buffer | null = null;
    if (frame.scope === "pairwise") {
      if (frame.toPeerId !== this.hostPeer.peerId) return;
      key = peerEntry.pairwiseKey;
    } else if (frame.scope === "group") {
      if (frame.keyEpoch === this.groupKeyEpoch) {
        key = this.groupKey;
      } else if (this.previousGroupKey && frame.keyEpoch === this.previousGroupKey.epoch) {
        key = this.previousGroupKey.key;
      }
    }
    if (!key) return;

    let plaintext: unknown;
    try {
      plaintext = decryptFramePayload(key, frame, {
        roomId: this.roomId,
        fromPeerId: frame.fromPeerId,
        toPeerId: frame.toPeerId ?? "*",
        scope: frame.scope,
        keyEpoch: frame.keyEpoch,
      });
    } catch {
      logger.warn("Dropped frame with invalid AES-GCM tag", { fromPeerId: frame.fromPeerId });
      return;
    }

    const parsed = SignalingMessageSchema.safeParse(plaintext);
    if (!parsed.success) return;
    const msg = parsed.data;
    peerEntry.lastHeartbeatMs = Date.now();
    peerEntry.peer.lastSeenAt = new Date().toISOString();

    if (msg.type === "heartbeat") {
      this.sendPairwiseEncrypted(peerEntry.peer.peerId, peerEntry.pairwiseKey, {
        v: PROTOCOL_VERSION,
        type: "heartbeat_ack",
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (!isPeerToPeer(msg) || msg.fromPeerId !== frame.fromPeerId) return;
    if (!msg.toPeerId || msg.toPeerId === this.hostPeer.peerId) {
      this.callbacks.onSignalingMessage(msg);
    }
  }

  private rejectPending(
    entry: PendingJoiner,
    code: Extract<SignalingMessage, { type: "auth_error" }>["code"],
    message: string
  ): void {
    clearTimeout(entry.authTimer);
    this.pending.delete(entry.peerId);
    this.recordFailedAttempt(entry.peerId);

    try {
      this.sendPairwiseEncrypted(entry.peerId, entry.pairwiseKey, {
        v: PROTOCOL_VERSION,
        type: "auth_error",
        code,
        message,
      });
    } catch {
      // ignore
    }

    this.sendWire({
      v: RELAY_PROTOCOL_VERSION,
      type: "relay_evict_peer",
      roomId: this.roomId,
      peerId: entry.peerId,
      reason: message,
    });
  }

  private async verifyAndAdmitJoiner(
    entry: PendingJoiner,
    auth: Extract<SignalingMessage, { type: "auth_response" }>
  ): Promise<void> {
    if (this.isRateLimited(entry.peerId)) {
      this.rejectPending(entry, "RATE_LIMITED", "Too many failed join attempts. Try again in a minute.");
      return;
    }
    if (this.inviteRevoked) {
      this.rejectPending(entry, "REVOKED_INVITE", "Session invite has been revoked by the host.");
      return;
    }
    if (Date.now() > this.inviteExpiresAtMs && !this.members.has(entry.peerId)) {
      this.rejectPending(entry, "EXPIRED_INVITE", "Session invite has expired. Request a rotated invite.");
      return;
    }

    const parsedInvite = parseInternetInviteToken(auth.inviteCode);
    if (
      !parsedInvite.ok ||
      parsedInvite.roomId !== this.roomId ||
      !timingSafeStringEqual(parsedInvite.secret, this.inviteSecret) ||
      !timingSafeStringEqual(parsedInvite.hostKeyFingerprintHex, this.hostKeyFingerprintHex)
    ) {
      this.rejectPending(entry, "INVALID_INVITE", "Invalid invite code or host key pin.");
      return;
    }

    if (auth.peerId !== entry.peerId || derivePeerId(auth.publicKeyB64) !== auth.peerId) {
      this.rejectPending(entry, "INVALID_SIGNATURE", "Peer ID does not match Ed25519 public key.");
      return;
    }

    const nonceValid = verifyCanonicalSignature(
      auth.publicKeyB64,
      joinProof({
        nonce: entry.nonce,
        sessionId: this.sessionId,
        peerId: auth.peerId,
        hostPeerId: this.hostPeer.peerId,
        channel: this.roomId,
      }),
      auth.nonceSignature
    );
    if (!nonceValid) {
      this.rejectPending(entry, "INVALID_SIGNATURE", "Invalid Ed25519 challenge signature.");
      return;
    }

    let registrarStatus: PeerRegistrarStatus = auth.registrarCredential
      ? "verified"
      : "unregistered";
    if (this.callbacks.verifyJoinerCredential) {
      const check = await this.callbacks.verifyJoinerCredential(
        auth.registrarCredential,
        auth.publicKeyB64
      );
      registrarStatus = check.status;
      if (!check.ok) {
        this.rejectPending(
          entry,
          check.errorCode ?? "INVALID_CREDENTIAL",
          check.errorMessage ?? "Registrar credential verification failed."
        );
        return;
      }
    }

    // Ensure pending entry was not evicted/timed out during async verification
    if (this.pending.get(entry.peerId) !== entry || this.stopping) {
      return;
    }
    // Checked last: others may have joined while the credential was being verified.
    if (this.admitted.size + 1 >= MAX_SESSION_PEERS && !this.admitted.has(auth.peerId)) {
      this.rejectPending(
        entry,
        "SESSION_FULL",
        `Session reached maximum capacity (${MAX_SESSION_PEERS} peers including host).`
      );
      return;
    }

    clearTimeout(entry.authTimer);
    this.pending.delete(entry.peerId);

    const nowIso = new Date().toISOString();
    const peer: SessionPeer = {
      peerId: auth.peerId,
      publicKeyB64: auth.publicKeyB64,
      role: "peer",
      joinedAt: nowIso,
      lastSeenAt: nowIso,
      ...(auth.registrarCredential ? { registrarCredential: auth.registrarCredential } : {}),
      registrarStatus,
    };
    this.members.add(auth.peerId);
    this.admitted.set(auth.peerId, {
      peer,
      pairwiseKey: entry.pairwiseKey,
      lastHeartbeatMs: Date.now(),
    });

    // Admit in relay routing table
    this.sendWire({
      v: RELAY_PROTOCOL_VERSION,
      type: "relay_admit_peer",
      roomId: this.roomId,
      peerId: auth.peerId,
    });

    // Deliver auth_ok + current groupKey strictly over pairwise X25519 channel
    const roster: SessionPeer[] = [
      this.hostPeer,
      ...Array.from(this.admitted.values()).map((a) => a.peer),
    ];
    const authOkPayload: E2eeAuthOkMessage = {
      v: PROTOCOL_VERSION,
      type: "e2ee_auth_ok",
      sessionId: this.sessionId,
      hostPeerId: this.hostPeer.peerId,
      peers: roster,
      maxDirectMeshPeers: MAX_DIRECT_MESH_PEERS,
      groupKeyB64: this.groupKey.toString("base64"),
      groupKeyEpoch: this.groupKeyEpoch,
    };
    this.sendPairwiseEncrypted(auth.peerId, entry.pairwiseKey, authOkPayload);

    // Notify all other admitted peers via group-encrypted peer_joined + notify host renderer
    const joinedMsg: SignalingMessage = {
      v: PROTOCOL_VERSION,
      type: "peer_joined",
      peer,
    };
    for (const other of this.admitted.values()) {
      if (other.peer.peerId !== auth.peerId) {
        this.sendGroupEncrypted(joinedMsg, other.peer.peerId);
      }
    }
    this.callbacks.onSignalingMessage(joinedMsg);
  }

  private rotateGroupKeyForRemainingPeers(reason: string): void {
    this.previousGroupKey = { epoch: this.groupKeyEpoch, key: this.groupKey };
    this.groupKey = generateGroupKey();
    this.groupKeyEpoch += 1;

    const update: GroupKeyUpdateMessage = {
      v: PROTOCOL_VERSION,
      type: "group_key_update",
      groupKeyB64: this.groupKey.toString("base64"),
      groupKeyEpoch: this.groupKeyEpoch,
      reason,
    };

    for (const remaining of this.admitted.values()) {
      this.sendPairwiseEncrypted(remaining.peer.peerId, remaining.pairwiseKey, update);
    }
  }

  private handlePeerRemoved(peerId: string, reason: "disconnect" | "timeout" | "kicked"): void {
    const pendingEntry = this.pending.get(peerId);
    if (pendingEntry) {
      clearTimeout(pendingEntry.authTimer);
      this.pending.delete(peerId);
    }

    if (!this.admitted.has(peerId)) return;
    this.admitted.delete(peerId);

    // Rotate group key so the departed/evicted peer cannot decrypt subsequent relayed frames
    this.rotateGroupKeyForRemainingPeers(`Peer ${peerId} left (${reason})`);

    const leftMsg: SignalingMessage = {
      v: PROTOCOL_VERSION,
      type: "peer_left",
      peerId,
      reason,
      timestamp: new Date().toISOString(),
    };
    this.sendGroupEncrypted(leftMsg);
    this.callbacks.onSignalingMessage(leftMsg);
  }

  private sweepStalePeers(): void {
    const now = Date.now();
    for (const [peerId, entry] of this.admitted.entries()) {
      if (now - entry.lastHeartbeatMs > HEARTBEAT_TIMEOUT_MS) {
        this.evict(peerId, "Heartbeat timeout");
        this.handlePeerRemoved(peerId, "timeout");
      }
    }
  }

  private stopTimers(): void {
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.heartbeatTimer = null;
    this.reconnectTimer = null;
  }

  private handleRelayLost(): void {
    this.stopTimers();
    this.ws = null;
    for (const peerId of this.admitted.keys()) this.handlePeerRemoved(peerId, "disconnect");
    this.clearPeerMaps();
    this.reconnect(0);
  }

  private reconnect(attempt: number): void {
    const delay = reconnectDelayMs(attempt);
    if (delay === null) {
      this.running = false;
      this.callbacks.onStateChange?.("error", `The relay (${this.relayUrl}) could not be reached again.`);
      return;
    }
    this.callbacks.onStateChange?.(
      "reconnecting",
      `Lost the relay (${this.relayUrl}). Attempt ${attempt + 1} starts in ${delay / 1000} s.`
    );
    this.reconnectTimer = setTimeout(() => {
      this.openRoom().then(
        () => this.callbacks.onStateChange?.("hosting", "The relay is back. Members can return."),
        (error: Error) => {
          logger.warn("Could not reopen the room", { error: error.message });
          if (!this.stopping) this.reconnect(attempt + 1);
        }
      );
    }, delay);
  }
}

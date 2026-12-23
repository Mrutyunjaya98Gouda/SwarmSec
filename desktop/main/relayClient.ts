/**
 * Host-Blind Internet Relay Joiner Client (Main Process).
 *
 * Connects OUTBOUND over CA-verified `wss://` to a public SwarmSec relay server,
 * verifies the Host's pinned Ed25519 public key BEFORE revealing the invite secret,
 * performs X25519 pairwise key agreement, and transparently encrypts/decrypts all
 * signaling and relayed CTI messages inside the Main Process.
 */

import crypto from "node:crypto";
import { WebSocket } from "ws";
import type { ConnectionState } from "../shared/events";
import { sha256Hex } from "../shared/hash";
import { derivePeerId } from "../shared/identity";
import {
  HEARTBEAT_INTERVAL_MS,
  joinProof,
  MAX_SIGNALING_MESSAGE_BYTES,
  parseInternetInviteToken,
  PROTOCOL_VERSION,
  type SessionPeer,
  type SignalingMessage,
} from "../shared/protocol";
import {
  InnerEncryptedMessageSchema,
  normalizeRelayWssUrl,
  parseRelayWireMessage,
  RELAY_PROTOCOL_VERSION,
  type RelayWireMessage,
} from "../shared/relayProtocol";
import type { RegistrarCredential } from "../shared/registrar";
import {
  decryptFramePayload,
  derivePairwiseKey,
  encryptFramePayload,
  generateX25519KeyPair,
} from "./e2ee";
import { verifyCanonicalSignature, type IdentityKeyStore } from "./keyStore";
import { createLogger } from "./logger";

const logger = createLogger("RelayClient");

const RECONNECT_DELAYS_MS = [1_500, 3_000, 6_000, 12_000, 20_000];
const TERMINAL_AUTH_CODES = new Set([
  "INVALID_INVITE",
  "EXPIRED_INVITE",
  "REVOKED_INVITE",
  "INVALID_SIGNATURE",
  "HOST_KEY_PIN_MISMATCH",
  "MISSING_CREDENTIAL",
  "INVALID_CREDENTIAL",
  "REVOKED_CREDENTIAL",
  "EXPIRED_CREDENTIAL",
  "ROOM_NOT_FOUND",
  "HOST_OFFLINE",
  "ROOM_FULL",
]);

export interface InternetRelayClientCallbacks {
  onSignalingMessage: (msg: SignalingMessage) => void;
  onStateChange: (state: ConnectionState, detail?: string) => void;
  getLocalRegistrarCredential?: () => RegistrarCredential | undefined;
}

export interface InternetRelayClientOptions {
  /** Test-only custom CA certificate for local wss://127.0.0.1 integration tests. */
  tlsCa?: string | Buffer;
  connectTimeoutMs?: number;
}

export interface InternetJoinResult {
  sessionId: string;
  hostPeerId: string;
  peers: SessionPeer[];
  maxDirectMeshPeers: number;
}

function timingSafeHexEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a.toLowerCase(), "utf8");
  const bufB = Buffer.from(b.toLowerCase(), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export class InternetRelayClient {
  private readonly keyStore: IdentityKeyStore;
  private readonly callbacks: InternetRelayClientCallbacks;
  private readonly tlsCa?: string | Buffer;
  private readonly connectTimeoutMs: number;

  private ws: WebSocket | null = null;
  private authenticated = false;
  private intentionalClose = false;
  /** Only a session that once worked is worth reconnecting to without being asked. */
  private wasConnected = false;
  private abortPendingConnect: (() => void) | null = null;

  private lastInviteCode = "";
  private lastRelayUrl = "";
  private roomId = "";
  private hostPeerId = "";
  private pairwiseKey: Buffer | null = null;

  private currentGroupEpoch = 0;
  private groupKeys = new Map<number, Buffer>();

  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectAttempt = 0;

  constructor(
    keyStore: IdentityKeyStore,
    callbacks: InternetRelayClientCallbacks,
    options: InternetRelayClientOptions = {}
  ) {
    this.keyStore = keyStore;
    this.callbacks = callbacks;
    this.tlsCa = options.tlsCa;
    this.connectTimeoutMs = options.connectTimeoutMs ?? 12_000;
  }

  public isConnected(): boolean {
    return this.authenticated && this.ws !== null && this.ws.readyState === WebSocket.OPEN;
  }

  /** Exposed for security verification tests (epoch inspection only; key never leaves Main Process). */
  public getGroupKeyEpoch(): number {
    return this.currentGroupEpoch;
  }

  public async connect(inviteCode: string, explicitRelayUrl?: string): Promise<InternetJoinResult> {
    this.wasConnected = false;
    this.reconnectAttempt = 0;
    return this.open(inviteCode, explicitRelayUrl);
  }

  private async open(inviteCode: string, explicitRelayUrl?: string): Promise<InternetJoinResult> {
    this.disconnectInternal();

    const parsedInvite = parseInternetInviteToken(inviteCode);
    if (!parsedInvite.ok) {
      this.callbacks.onStateChange("error", parsedInvite.error);
      throw new Error(parsedInvite.error);
    }

    const chosenRelay = explicitRelayUrl?.trim() || parsedInvite.relayUrl || "";
    const normalizedRelayUrl = normalizeRelayWssUrl(chosenRelay);

    this.intentionalClose = false;
    this.lastInviteCode = parsedInvite.normalizedToken;
    this.lastRelayUrl = normalizedRelayUrl;
    this.roomId = parsedInvite.roomId;

    return this.openAndAuthenticate(
      normalizedRelayUrl,
      parsedInvite.roomId,
      parsedInvite.hostKeyFingerprintHex,
      parsedInvite.normalizedToken
    );
  }

  public async reconnect(): Promise<InternetJoinResult> {
    if (!this.lastInviteCode || !this.lastRelayUrl) {
      throw new Error("No previous internet session to reconnect to.");
    }
    return this.connect(this.lastInviteCode, this.lastRelayUrl);
  }

  public send(msg: SignalingMessage): void {
    if (!this.isConnected() || !this.ws) return;
    const identity = this.keyStore.getSummary();

    if (msg.type === "heartbeat" && this.pairwiseKey && this.hostPeerId) {
      const aad = {
        roomId: this.roomId,
        fromPeerId: identity.peerId,
        toPeerId: this.hostPeerId,
        scope: "pairwise" as const,
        keyEpoch: 0,
      };
      const enc = encryptFramePayload(this.pairwiseKey, msg, aad);
      this.sendWire({
        v: RELAY_PROTOCOL_VERSION,
        type: "relay_encrypted_frame",
        roomId: this.roomId,
        fromPeerId: identity.peerId,
        toPeerId: this.hostPeerId,
        scope: "pairwise",
        keyEpoch: 0,
        ...enc,
      });
      return;
    }

    const groupKey = this.groupKeys.get(this.currentGroupEpoch);
    if (!groupKey) return;

    const toPeerId =
      msg.type === "rtc_offer" || msg.type === "rtc_answer" || msg.type === "rtc_ice"
        ? msg.toPeerId
        : msg.type === "relay_threat_message"
          ? msg.toPeerId
          : undefined;

    const aad = {
      roomId: this.roomId,
      fromPeerId: identity.peerId,
      toPeerId: toPeerId ?? "*",
      scope: "group" as const,
      keyEpoch: this.currentGroupEpoch,
    };
    const enc = encryptFramePayload(groupKey, msg, aad);
    this.sendWire({
      v: RELAY_PROTOCOL_VERSION,
      type: "relay_encrypted_frame",
      roomId: this.roomId,
      fromPeerId: identity.peerId,
      ...(toPeerId ? { toPeerId } : {}),
      scope: "group",
      keyEpoch: this.currentGroupEpoch,
      ...enc,
    });
  }

  public async disconnect(): Promise<void> {
    this.disconnectInternal();
    this.callbacks.onStateChange("disconnected", "Left internet relay session");
  }

  private disconnectInternal(): void {
    this.intentionalClose = true;
    this.abortPendingConnect?.();
    this.authenticated = false;
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    const ws = this.ws;
    this.ws = null;
    if (ws) {
      try {
        ws.removeAllListeners();
        // Closing a socket that is still connecting emits an error, which must not be fatal.
        ws.on("error", () => {});
        if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
          ws.close(1000, "Client disconnect");
        }
      } catch {
        // ignore
      }
    }
    this.pairwiseKey = null;
    this.groupKeys.clear();
    this.currentGroupEpoch = 0;
  }

  private sendWire(msg: RelayWireMessage): void {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(msg));
    }
  }

  private openAndAuthenticate(
    relayUrl: string,
    roomId: string,
    expectedHostKeyFingerprintHex: string,
    normalizedInviteToken: string
  ): Promise<InternetJoinResult> {
    return new Promise((resolve, reject) => {
      const identity = this.keyStore.getSummary();
      const localX25519 = generateX25519KeyPair();
      this.pairwiseKey = null;
      this.hostPeerId = "";

      this.callbacks.onStateChange("connecting", `Connecting to Host-Blind relay (${relayUrl})…`);

      let settled = false;
      const ws = new WebSocket(relayUrl, {
        handshakeTimeout: this.connectTimeoutMs,
        rejectUnauthorized: true,
        maxPayload: MAX_SIGNALING_MESSAGE_BYTES,
        ...(this.tlsCa ? { ca: this.tlsCa } : {}),
      });
      this.ws = ws;

      const fail = (message: string, code?: string) => {
        if (settled) return;
        settled = true;
        clearTimeout(timeout);
        if (code && TERMINAL_AUTH_CODES.has(code)) {
          this.intentionalClose = true;
        }
        try {
          ws.close(1008, code ?? "AUTH_FAILED");
        } catch {
          // ignore
        }
        this.abortPendingConnect = null;
        this.callbacks.onStateChange("error", message);
        reject(new Error(message));
      };
      this.abortPendingConnect = () => {
        this.abortPendingConnect = null;
        settled = true;
        clearTimeout(timeout);
        reject(new Error("The connection attempt was cancelled."));
      };

      const timeout = setTimeout(() => {
        fail(`Timed out connecting to internet relay room at ${relayUrl}.`);
      }, this.connectTimeoutMs);

      ws.once("open", () => {
        this.sendWire({
          v: RELAY_PROTOCOL_VERSION,
          type: "relay_join_room",
          roomId,
          peerId: identity.peerId,
          peerX25519PubB64: localX25519.publicKeyB64,
        });
      });

      ws.on("message", (raw) => {
        const buf = Buffer.isBuffer(raw)
          ? raw
          : Array.isArray(raw)
            ? Buffer.concat(raw)
            : Buffer.from(raw as ArrayBuffer);
        const parsed = parseRelayWireMessage(buf);
        if (!parsed.ok) return;
        const wire = parsed.data;

        if (wire.type === "relay_error") {
          if (!settled) {
            fail(`Relay error (${wire.code}): ${wire.message}`, wire.code);
          } else if (wire.code === "HOST_OFFLINE" || wire.code === "UNAUTHORIZED") {
            this.intentionalClose = true;
            this.callbacks.onStateChange("disconnected", wire.message);
          }
          return;
        }

        if (!settled && wire.type === "relay_host_challenge") {
          // 1. Verify Host's Ed25519 public key pin BEFORE deriving key or sending inviteSecret
          const actualFingerprint = sha256Hex(wire.hostPublicKeyB64.trim());
          if (!timingSafeHexEqual(actualFingerprint, expectedHostKeyFingerprintHex)) {
            fail(
              "HOST_KEY_PIN_MISMATCH: Host Ed25519 public key does not match invite pin. Aborting before sending invite secret.",
              "HOST_KEY_PIN_MISMATCH"
            );
            return;
          }
          if (derivePeerId(wire.hostPublicKeyB64) !== wire.hostPeerId) {
            fail(
              "INVALID_SIGNATURE: Host peerId does not match pinned Ed25519 public key.",
              "INVALID_SIGNATURE"
            );
            return;
          }

          // 2. Verify Host's RFC 8785 signature binding X25519 ephemeral keys & nonce
          const handshakeValid = verifyCanonicalSignature(
            wire.hostPublicKeyB64,
            {
              type: "relay_host_challenge",
              roomId,
              sessionId: wire.sessionId,
              hostPeerId: wire.hostPeerId,
              hostPublicKeyB64: wire.hostPublicKeyB64,
              hostX25519PubB64: wire.hostX25519PubB64,
              joinerPeerId: identity.peerId,
              joinerX25519PubB64: localX25519.publicKeyB64,
              nonce: wire.nonce,
            },
            wire.handshakeSignature
          );
          if (!handshakeValid) {
            fail(
              "INVALID_SIGNATURE: Host X25519 handshake signature verification failed (possible relay MitM).",
              "INVALID_SIGNATURE"
            );
            return;
          }

          // 3. Derive pairwise key & decrypt auth_challenge
          let pairwiseKey: Buffer;
          try {
            pairwiseKey = derivePairwiseKey(
              localX25519.privateKey,
              wire.hostX25519PubB64,
              roomId,
              identity.peerId,
              wire.hostPeerId
            );
          } catch (err) {
            fail(`X25519 key agreement failed: ${err instanceof Error ? err.message : String(err)}`);
            return;
          }

          let challengeObj: unknown;
          try {
            challengeObj = decryptFramePayload(pairwiseKey, wire, {
              roomId,
              fromPeerId: wire.hostPeerId,
              toPeerId: identity.peerId,
              scope: "pairwise",
              keyEpoch: 0,
            });
          } catch {
            fail("INVALID_SIGNATURE: Failed to decrypt host challenge.", "INVALID_SIGNATURE");
            return;
          }

          const inner = InnerEncryptedMessageSchema.safeParse(challengeObj);
          if (
            !inner.success ||
            inner.data.type !== "auth_challenge" ||
            inner.data.nonce !== wire.nonce ||
            inner.data.sessionId !== wire.sessionId
          ) {
            fail("Invalid decrypted host challenge payload.");
            return;
          }

          this.hostPeerId = wire.hostPeerId;
          this.pairwiseKey = pairwiseKey;

          // 4. Sign nonce with Joiner Ed25519 key & send encrypted auth_response
          const nonceSignature = this.keyStore.signCanonical(
            joinProof({
              nonce: wire.nonce,
              sessionId: wire.sessionId,
              peerId: identity.peerId,
              hostPeerId: wire.hostPeerId,
              channel: roomId,
            })
          );
          const registrarCredential = this.callbacks.getLocalRegistrarCredential?.();
          const authResponse: SignalingMessage = {
            v: PROTOCOL_VERSION,
            type: "auth_response",
            inviteCode: normalizedInviteToken,
            peerId: identity.peerId,
            publicKeyB64: identity.publicKeyB64,
            nonceSignature,
            ...(registrarCredential ? { registrarCredential } : {}),
          };
          const enc = encryptFramePayload(pairwiseKey, authResponse, {
            roomId,
            fromPeerId: identity.peerId,
            toPeerId: wire.hostPeerId,
            scope: "pairwise",
            keyEpoch: 0,
          });
          this.sendWire({
            v: RELAY_PROTOCOL_VERSION,
            type: "relay_encrypted_frame",
            roomId,
            fromPeerId: identity.peerId,
            toPeerId: wire.hostPeerId,
            scope: "pairwise",
            keyEpoch: 0,
            ...enc,
          });
          return;
        }

        if (wire.type === "relay_encrypted_frame") {
          this.handleIncomingEncryptedFrame(wire, (result) => {
            if (!settled) {
              settled = true;
              clearTimeout(timeout);
              this.abortPendingConnect = null;
              this.authenticated = true;
              this.wasConnected = true;
              this.reconnectAttempt = 0;
              this.startHeartbeat();
              this.callbacks.onStateChange(
                "connected",
                `Authenticated via Host-Blind E2EE relay (${relayUrl})`
              );
              resolve(result);
            }
          }, (errMsg, errCode) => {
            if (!settled) fail(errMsg, errCode);
          });
        }
      });

      ws.on("error", (err) => {
        if (!settled) {
          fail(`Could not connect to internet relay (${relayUrl}): ${err.message}`);
        } else {
          logger.warn("Relay client socket error", { message: err.message });
        }
      });

      ws.once("close", (_code, reasonBuf) => {
        if (!settled) {
          const reason = reasonBuf.toString("utf8") || "Relay closed connection";
          fail(`Internet relay connection closed: ${reason}`);
        }
        this.authenticated = false;
        if (this.heartbeatTimer) {
          clearInterval(this.heartbeatTimer);
          this.heartbeatTimer = null;
        }
        if (!this.intentionalClose && this.wasConnected) {
          this.scheduleReconnect();
        }
      });
    });
  }

  private handleIncomingEncryptedFrame(
    frame: Extract<RelayWireMessage, { type: "relay_encrypted_frame" }>,
    onAuthOk: (result: InternetJoinResult) => void,
    onAuthError: (msg: string, code: string) => void
  ): void {
    const identity = this.keyStore.getSummary();
    let key: Buffer | undefined;

    if (frame.scope === "pairwise") {
      if (frame.fromPeerId !== this.hostPeerId || frame.toPeerId !== identity.peerId) return;
      key = this.pairwiseKey ?? undefined;
    } else {
      key = this.groupKeys.get(frame.keyEpoch);
    }
    if (!key) return;

    let decrypted: unknown;
    try {
      decrypted = decryptFramePayload(key, frame, {
        roomId: this.roomId,
        fromPeerId: frame.fromPeerId,
        toPeerId: frame.toPeerId ?? "*",
        scope: frame.scope,
        keyEpoch: frame.keyEpoch,
      });
    } catch {
      logger.warn("Dropped incoming encrypted frame with invalid AES-GCM auth tag", {
        fromPeerId: frame.fromPeerId,
        scope: frame.scope,
        keyEpoch: frame.keyEpoch,
      });
      return;
    }

    const parsed = InnerEncryptedMessageSchema.safeParse(decrypted);
    if (!parsed.success) return;
    const msg = parsed.data;

    if (msg.type === "e2ee_auth_ok") {
      if (frame.scope !== "pairwise" || frame.fromPeerId !== this.hostPeerId) return;
      const groupKeyBuf = Buffer.from(msg.groupKeyB64, "base64");
      if (groupKeyBuf.length !== 32) {
        onAuthError("Invalid group key received from host.", "PROTOCOL_ERROR");
        return;
      }
      this.groupKeys.clear();
      this.groupKeys.set(msg.groupKeyEpoch, groupKeyBuf);
      this.currentGroupEpoch = msg.groupKeyEpoch;

      const standardAuthOk: SignalingMessage = {
        v: PROTOCOL_VERSION,
        type: "auth_ok",
        sessionId: msg.sessionId,
        hostPeerId: msg.hostPeerId,
        peers: msg.peers,
        maxDirectMeshPeers: msg.maxDirectMeshPeers,
      };
      this.callbacks.onSignalingMessage(standardAuthOk);
      onAuthOk({
        sessionId: msg.sessionId,
        hostPeerId: msg.hostPeerId,
        peers: msg.peers,
        maxDirectMeshPeers: msg.maxDirectMeshPeers,
      });
      return;
    }

    if (msg.type === "group_key_update") {
      if (frame.scope !== "pairwise" || frame.fromPeerId !== this.hostPeerId) return;
      if (msg.groupKeyEpoch <= this.currentGroupEpoch) return;
      const nextKey = Buffer.from(msg.groupKeyB64, "base64");
      if (nextKey.length !== 32) return;
      this.groupKeys.set(msg.groupKeyEpoch, nextKey);
      this.currentGroupEpoch = msg.groupKeyEpoch;
      // Prune stale epochs older than current - 1
      for (const epoch of this.groupKeys.keys()) {
        if (epoch < this.currentGroupEpoch - 1) {
          this.groupKeys.delete(epoch);
        }
      }
      return;
    }

    if (msg.type === "auth_error") {
      onAuthError(`${msg.code}: ${msg.message}`, msg.code);
      return;
    }

    if (msg.type === "host_shutdown") {
      this.intentionalClose = true;
      this.callbacks.onSignalingMessage(msg);
      this.callbacks.onStateChange("disconnected", msg.reason);
      return;
    }

    // Verify inner sender matches outer authenticated relay sender when present
    if (
      (msg.type === "rtc_offer" ||
        msg.type === "rtc_answer" ||
        msg.type === "rtc_ice" ||
        msg.type === "relay_threat_message") &&
      msg.fromPeerId !== frame.fromPeerId
    ) {
      return;
    }

    this.callbacks.onSignalingMessage(msg);
  }

  private startHeartbeat(): void {
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    this.heartbeatTimer = setInterval(() => {
      if (!this.isConnected()) return;
      const identity = this.keyStore.getSummary();
      this.send({
        v: PROTOCOL_VERSION,
        type: "heartbeat",
        peerId: identity.peerId,
        timestamp: new Date().toISOString(),
      });
    }, HEARTBEAT_INTERVAL_MS);
    this.heartbeatTimer.unref();
  }

  private scheduleReconnect(): void {
    if (this.intentionalClose || !this.lastInviteCode || !this.lastRelayUrl) return;
    const delay = RECONNECT_DELAYS_MS[Math.min(this.reconnectAttempt, RECONNECT_DELAYS_MS.length - 1)];
    this.reconnectAttempt += 1;
    this.callbacks.onStateChange(
      "reconnecting",
      `Relay connection lost — retrying in ${delay / 1000}s (attempt ${this.reconnectAttempt})…`
    );
    this.reconnectTimer = setTimeout(() => {
      if (this.intentionalClose) return;
      void this.open(this.lastInviteCode, this.lastRelayUrl).catch((err) => {
        logger.warn("Internet relay reconnect attempt failed", {
          error: err instanceof Error ? err.message : String(err),
        });
      });
    }, delay);
  }
}

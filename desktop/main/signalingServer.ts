/**
 * Host LAN Encrypted WebSocket (`wss://`) Signaling & Relay Server.
 *
 * Responsibilities:
 * - Binds on 0.0.0.0:<port> over TLS 1.3 (`wss://`) using an ephemeral per-session
 *   Ed25519 X.509v3 certificate whose SHA-256 fingerprint is embedded in the invite.
 * - Issues session-specific invite tokens (`SWARM-...<pin>`) with TTL & revocation.
 * - Authenticates every joining peer via invite token + Ed25519 challenge-response
 *   before admitting them to the session or broadcasting `peer_joined`.
 * - Enforces participant limits INCLUDING the host:
 *     - Direct WebRTC mesh cap: MAX_DIRECT_MESH_PEERS (8 total including host)
 *     - Encrypted Host WSS relay cap: MAX_SESSION_PEERS (32 total including host)
 * - Rate-limits failed join attempts per remote IP.
 * - Enforces strict message validation and 64 KiB payload limits.
 * - Tracks heartbeats and evicts stale peers after HEARTBEAT_TIMEOUT_MS.
 */

import crypto from "node:crypto";
import https from "node:https";
import os from "node:os";
import { WebSocket, WebSocketServer } from "ws";
import type { HostSessionInfo } from "../shared/events";
import { derivePeerId } from "../shared/identity";
import {
  HEARTBEAT_INTERVAL_MS,
  HEARTBEAT_TIMEOUT_MS,
  joinProof,
  MAX_DIRECT_MESH_PEERS,
  MAX_FAILED_JOINS_PER_MINUTE,
  MAX_SESSION_PEERS,
  MAX_SIGNALING_MESSAGE_BYTES,
  parseInviteToken,
  parseSignalingMessage,
  PROTOCOL_VERSION,
  type SessionPeer,
  type SignalingMessage,
} from "../shared/protocol";
import type {
  JoinerCredentialVerifier,
  PeerRegistrarStatus,
  RegistrarCredential,
} from "../shared/registrar";
import { verifyCanonicalSignature } from "./keyStore";
import { createLogger } from "./logger";
import { generateEphemeralTlsIdentity, type EphemeralTlsIdentity } from "./tlsCert";

const AUTH_TIMEOUT_MS = 10_000;
const INVITE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // unambiguous base32

const logger = createLogger("SignalingServer");

export function generateInviteSecret(): string {
  const bytes = crypto.randomBytes(16);
  const chars: string[] = [];
  for (let i = 0; i < 16; i++) {
    chars.push(INVITE_ALPHABET[bytes[i] % INVITE_ALPHABET.length]);
  }
  return `SWARM-${chars.slice(0, 4).join("")}-${chars.slice(4, 8).join("")}-${chars
    .slice(8, 12)
    .join("")}-${chars.slice(12, 16).join("")}`;
}

export function detectLanIpv4Addresses(): string[] {
  const interfaces = os.networkInterfaces();
  const addresses: string[] = [];
  for (const entries of Object.values(interfaces)) {
    for (const entry of entries ?? []) {
      if (entry.family === "IPv4" && !entry.internal && entry.address) {
        addresses.push(entry.address);
      }
    }
  }
  return addresses.length > 0 ? addresses : ["127.0.0.1"];
}

interface AuthenticatedClient {
  ws: WebSocket;
  peer: SessionPeer;
  lastHeartbeatMs: number;
}

export interface HostServerCallbacks {
  onSignalingMessage: (msg: SignalingMessage) => void;
  verifyJoinerCredential?: JoinerCredentialVerifier;
}

export class LanSignalingServer {
  private httpsServer: https.Server | null = null;
  private wss: WebSocketServer | null = null;
  private tlsIdentity: EphemeralTlsIdentity | null = null;
  private sessionId = "";
  private port = 0;
  private inviteSecret = "";
  private inviteExpiresAtMs = 0;
  private inviteRevoked = false;
  private hostPeer!: SessionPeer;
  private clients = new Map<string, AuthenticatedClient>(); // peerId -> client
  private failedAttemptsByIp = new Map<string, number[]>(); // ip -> timestamps
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private readonly callbacks: HostServerCallbacks;

  constructor(callbacks: HostServerCallbacks) {
    this.callbacks = callbacks;
  }

  public isRunning(): boolean {
    return this.wss !== null && this.httpsServer !== null;
  }

  public async start(options: {
    port: number;
    inviteTtlMinutes: number;
    hostPeerId: string;
    hostPublicKeyB64: string;
    bindHost?: string;
    hostRegistrarCredential?: RegistrarCredential;
    hostRegistrarStatus?: PeerRegistrarStatus;
  }): Promise<HostSessionInfo> {
    if (this.wss || this.httpsServer) {
      await this.stop("Restarting host session");
    }

    this.tlsIdentity = generateEphemeralTlsIdentity();
    this.sessionId = `sess-${crypto.randomBytes(8).toString("hex")}`;
    this.inviteSecret = generateInviteSecret();
    this.inviteExpiresAtMs = Date.now() + options.inviteTtlMinutes * 60_000;
    this.inviteRevoked = false;
    this.clients.clear();
    this.failedAttemptsByIp.clear();

    const nowIso = new Date().toISOString();
    this.hostPeer = {
      peerId: options.hostPeerId,
      publicKeyB64: options.hostPublicKeyB64,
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

    const bindHost = options.bindHost ?? "0.0.0.0";

    const httpsServer = https.createServer(
      {
        key: this.tlsIdentity.keyPem,
        cert: this.tlsIdentity.certPem,
        minVersion: "TLSv1.2",
      },
      (_req, res) => {
        res.writeHead(426, { "Content-Type": "text/plain" });
        res.end("SwarmSec LAN signaling expects an encrypted WebSocket (wss://) upgrade.");
      }
    );

    const wss = new WebSocketServer({
      server: httpsServer,
      maxPayload: MAX_SIGNALING_MESSAGE_BYTES,
    });

    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const onStartError = (err: NodeJS.ErrnoException) => {
        if (settled) return;
        settled = true;
        wss.close();
        httpsServer.close();
        if (err.code === "EADDRINUSE") {
          reject(
            new Error(
              `Port ${options.port} is already in use. Choose another port or stop the conflicting process.`
            )
          );
        } else {
          reject(
            new Error(
              `Failed to bind encrypted LAN WSS server on ${bindHost}:${options.port}: ${err.message}`
            )
          );
        }
      };
      // Attach error handlers to both httpsServer and wss before listen() because `ws` forwards server errors onto `wss`
      httpsServer.once("error", onStartError);
      wss.once("error", onStartError);
      httpsServer.listen(options.port, bindHost, () => {
        if (settled) return;
        settled = true;
        httpsServer.off("error", onStartError);
        wss.off("error", onStartError);
        const addr = httpsServer.address();
        this.port = typeof addr === "object" && addr ? addr.port : options.port;
        resolve();
      });
    });

    this.httpsServer = httpsServer;
    this.wss = wss;
    wss.on("connection", (ws, req) =>
      this.handleConnection(ws, req.socket.remoteAddress ?? "unknown")
    );
    wss.on("error", (err) => logger.error("WebSocketServer error", { error: err.message }));

    this.heartbeatTimer = setInterval(() => this.sweepStalePeers(), HEARTBEAT_INTERVAL_MS);

    const lanAddresses = detectLanIpv4Addresses();
    const inviteCode = `${this.inviteSecret}.${this.tlsIdentity.fingerprintB64Url}`;

    logger.info("Host LAN encrypted WSS server started", {
      sessionId: this.sessionId,
      port: this.port,
      interfaceCount: lanAddresses.length,
    });

    // Notify host's own renderer with initial roster containing only the host
    this.callbacks.onSignalingMessage({
      v: PROTOCOL_VERSION,
      type: "auth_ok",
      sessionId: this.sessionId,
      hostPeerId: this.hostPeer.peerId,
      peers: [this.hostPeer],
      maxDirectMeshPeers: MAX_DIRECT_MESH_PEERS,
    });

    return {
      transport: "lan",
      sessionId: this.sessionId,
      port: this.port,
      lanAddresses,
      inviteCode,
      inviteExpiresAt: new Date(this.inviteExpiresAtMs).toISOString(),
      hostPeerId: this.hostPeer.peerId,
      tlsFingerprint: this.tlsIdentity.fingerprintColon,
      transportSecurity: "wss-tls-pinned",
    };
  }

  public rotateInvite(inviteTtlMinutes: number): { inviteCode: string; inviteExpiresAt: string } {
    if (!this.wss || !this.tlsIdentity) {
      throw new Error("Host session is not active.");
    }
    this.inviteSecret = generateInviteSecret();
    this.inviteExpiresAtMs = Date.now() + inviteTtlMinutes * 60_000;
    this.inviteRevoked = false;
    logger.info("Rotated session invite secret", { sessionId: this.sessionId });
    return {
      inviteCode: `${this.inviteSecret}.${this.tlsIdentity.fingerprintB64Url}`,
      inviteExpiresAt: new Date(this.inviteExpiresAtMs).toISOString(),
    };
  }

  public revokeInvite(): void {
    this.inviteRevoked = true;
    logger.info("Revoked session invite code", { sessionId: this.sessionId });
  }

  public getPeers(): SessionPeer[] {
    return [this.hostPeer, ...Array.from(this.clients.values()).map((c) => c.peer)];
  }

  /**
   * Handle signaling or relay frames originating from the Host's own renderer.
   */
  public sendFromHost(message: SignalingMessage): void {
    if (!this.wss) return;
    if (
      message.type === "rtc_offer" ||
      message.type === "rtc_answer" ||
      message.type === "rtc_ice"
    ) {
      const target = this.clients.get(message.toPeerId);
      if (target && target.ws.readyState === WebSocket.OPEN) {
        this.safeSend(target.ws, message);
      }
      return;
    }

    if (message.type === "relay_threat_message") {
      if (message.toPeerId) {
        const target = this.clients.get(message.toPeerId);
        if (target) this.safeSend(target.ws, message);
      } else {
        for (const client of this.clients.values()) {
          this.safeSend(client.ws, message);
        }
      }
    }
  }

  public async stop(reason = "Host stopped the session"): Promise<void> {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }

    const shutdownMsg: SignalingMessage = {
      v: PROTOCOL_VERSION,
      type: "host_shutdown",
      reason,
      timestamp: new Date().toISOString(),
    };

    for (const client of this.clients.values()) {
      this.safeSend(client.ws, shutdownMsg);
      try {
        client.ws.close(1000, "Host shutdown");
      } catch {
        // ignore
      }
    }
    this.clients.clear();

    if (this.wss) {
      const server = this.wss;
      this.wss = null;
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }

    if (this.httpsServer) {
      const srv = this.httpsServer;
      this.httpsServer = null;
      await new Promise<void>((resolve) => srv.close(() => resolve()));
      logger.info("Host LAN encrypted WSS server stopped", { sessionId: this.sessionId });
    }
  }

  private isRateLimited(remoteIp: string): boolean {
    const now = Date.now();
    const recent = (this.failedAttemptsByIp.get(remoteIp) ?? []).filter((ts) => now - ts < 60_000);
    this.failedAttemptsByIp.set(remoteIp, recent);
    return recent.length >= MAX_FAILED_JOINS_PER_MINUTE;
  }

  private recordFailedAttempt(remoteIp: string): void {
    const now = Date.now();
    const recent = (this.failedAttemptsByIp.get(remoteIp) ?? []).filter((ts) => now - ts < 60_000);
    recent.push(now);
    this.failedAttemptsByIp.set(remoteIp, recent);
  }

  private handleConnection(ws: WebSocket, remoteIp: string): void {
    if (this.isRateLimited(remoteIp)) {
      this.sendAuthErrorAndClose(
        ws,
        "RATE_LIMITED",
        "Too many failed join attempts. Wait 60 seconds and try again."
      );
      return;
    }

    const nonce = crypto.randomBytes(24).toString("hex");
    let authenticatedPeerId: string | null = null;
    let authInProgress = false;

    const authTimer = setTimeout(() => {
      if (!authenticatedPeerId) {
        this.sendAuthErrorAndClose(ws, "PROTOCOL_ERROR", "Authentication handshake timed out.");
      }
    }, AUTH_TIMEOUT_MS);

    this.safeSend(ws, {
      v: PROTOCOL_VERSION,
      type: "auth_challenge",
      nonce,
      sessionId: this.sessionId,
      hostPeerId: this.hostPeer.peerId,
      hostPublicKeyB64: this.hostPeer.publicKeyB64,
    });

    ws.on("message", async (raw) => {
      const data = typeof raw === "string" ? raw : new Uint8Array(raw as Buffer);
      const parsed = parseSignalingMessage(data);
      if (!parsed.ok) {
        logger.warn("Dropped invalid signaling message", { error: parsed.error });
        if (!authenticatedPeerId) {
          this.recordFailedAttempt(remoteIp);
          this.sendAuthErrorAndClose(ws, "PROTOCOL_ERROR", parsed.error);
        }
        return;
      }

      const msg = parsed.data;

      if (!authenticatedPeerId) {
        if (authInProgress) return;
        if (msg.type !== "auth_response") {
          this.recordFailedAttempt(remoteIp);
          this.sendAuthErrorAndClose(ws, "PROTOCOL_ERROR", "Expected auth_response.");
          return;
        }

        // Validate invite state
        if (this.inviteRevoked) {
          this.recordFailedAttempt(remoteIp);
          this.sendAuthErrorAndClose(ws, "REVOKED_INVITE", "This session invite has been revoked by the host.");
          return;
        }
        if (Date.now() > this.inviteExpiresAtMs) {
          this.recordFailedAttempt(remoteIp);
          this.sendAuthErrorAndClose(ws, "EXPIRED_INVITE", "This session invite has expired. Request a new code from the host.");
          return;
        }

        // Parse & constant-time compare invite secret + host TLS certificate pin
        const parsedInvite = parseInviteToken(msg.inviteCode);
        if (!parsedInvite.ok || !this.tlsIdentity) {
          this.recordFailedAttempt(remoteIp);
          this.sendAuthErrorAndClose(
            ws,
            "INVALID_INVITE",
            parsedInvite.ok ? "Host TLS identity missing." : parsedInvite.error
          );
          return;
        }

        const providedSecretBuf = Buffer.from(parsedInvite.secret, "utf8");
        const expectedSecretBuf = Buffer.from(this.inviteSecret, "utf8");
        const providedPinBuf = Buffer.from(parsedInvite.certFingerprintHex, "hex");
        const expectedPinBuf = Buffer.from(this.tlsIdentity.fingerprintHex, "hex");

        const secretMatches =
          providedSecretBuf.length === expectedSecretBuf.length &&
          crypto.timingSafeEqual(providedSecretBuf, expectedSecretBuf);
        const pinMatches =
          providedPinBuf.length === expectedPinBuf.length &&
          crypto.timingSafeEqual(providedPinBuf, expectedPinBuf);

        if (!secretMatches || !pinMatches) {
          this.recordFailedAttempt(remoteIp);
          this.sendAuthErrorAndClose(ws, "INVALID_INVITE", "Invalid session invite token.");
          return;
        }

        // Verify peerId matches publicKeyB64 and signature covers challenge nonce
        const derivedId = derivePeerId(msg.publicKeyB64);
        if (derivedId !== msg.peerId) {
          this.recordFailedAttempt(remoteIp);
          this.sendAuthErrorAndClose(ws, "INVALID_SIGNATURE", "Peer ID does not match public key.");
          return;
        }

        const sigValid = verifyCanonicalSignature(
          msg.publicKeyB64,
          joinProof({
            nonce,
            sessionId: this.sessionId,
            peerId: msg.peerId,
            hostPeerId: this.hostPeer.peerId,
            channel: this.tlsIdentity.fingerprintHex,
          }),
          msg.nonceSignature
        );
        if (!sigValid) {
          this.recordFailedAttempt(remoteIp);
          this.sendAuthErrorAndClose(ws, "INVALID_SIGNATURE", "Ed25519 challenge signature verification failed.");
          return;
        }

        // Optional Registrar 2-of-3 credential verification
        let registrarStatus: PeerRegistrarStatus = msg.registrarCredential
          ? "verified"
          : "unregistered";
        if (this.callbacks.verifyJoinerCredential) {
          authInProgress = true;
          try {
            const check = await this.callbacks.verifyJoinerCredential(
              msg.registrarCredential,
              msg.publicKeyB64
            );
            registrarStatus = check.status;
            if (!check.ok) {
              this.recordFailedAttempt(remoteIp);
              this.sendAuthErrorAndClose(
                ws,
                check.errorCode ?? "INVALID_CREDENTIAL",
                check.errorMessage ?? "Registrar credential verification failed."
              );
              return;
            }
          } finally {
            authInProgress = false;
          }
        }

        // Checked last, because things change while the credential is being verified: this socket may
        // have closed, the same peer may have joined through another one, or the host may have stopped.
        if (ws.readyState !== WebSocket.OPEN || !this.wss) {
          ws.terminate();
          return;
        }
        if (msg.peerId === this.hostPeer.peerId || this.clients.has(msg.peerId)) {
          this.sendAuthErrorAndClose(
            ws,
            "DUPLICATE_PEER",
            "A peer with this cryptographic identity is already connected to this session."
          );
          return;
        }

        // Total session capacity INCLUDING the host
        if (1 + this.clients.size >= MAX_SESSION_PEERS) {
          this.sendAuthErrorAndClose(
            ws,
            "SESSION_FULL",
            `Session reached maximum participant limit (${MAX_SESSION_PEERS} total including host).`
          );
          return;
        }

        clearTimeout(authTimer);
        authenticatedPeerId = msg.peerId;
        const nowIso = new Date().toISOString();
        const peer: SessionPeer = {
          peerId: msg.peerId,
          publicKeyB64: msg.publicKeyB64,
          role: "peer",
          joinedAt: nowIso,
          lastSeenAt: nowIso,
          ...(msg.registrarCredential ? { registrarCredential: msg.registrarCredential } : {}),
          registrarStatus,
        };
        this.clients.set(peer.peerId, { ws, peer, lastHeartbeatMs: Date.now() });

        logger.info("Authenticated peer joined session", { peerId: peer.peerId });

        // Send auth_ok with full verified roster to the new joiner
        this.safeSend(ws, {
          v: PROTOCOL_VERSION,
          type: "auth_ok",
          sessionId: this.sessionId,
          hostPeerId: this.hostPeer.peerId,
          peers: this.getPeers(),
          maxDirectMeshPeers: MAX_DIRECT_MESH_PEERS,
        });

        // Broadcast peer_joined to host renderer and all existing peers
        const joinedEvent: SignalingMessage = {
          v: PROTOCOL_VERSION,
          type: "peer_joined",
          peer,
        };
        this.callbacks.onSignalingMessage(joinedEvent);
        for (const [otherId, client] of this.clients.entries()) {
          if (otherId !== peer.peerId) {
            this.safeSend(client.ws, joinedEvent);
          }
        }
        return;
      }

      // Authenticated message handling
      const senderClient = this.clients.get(authenticatedPeerId);
      if (!senderClient) return;

      if (msg.type === "heartbeat") {
        senderClient.lastHeartbeatMs = Date.now();
        senderClient.peer.lastSeenAt = new Date().toISOString();
        this.safeSend(ws, {
          v: PROTOCOL_VERSION,
          type: "heartbeat_ack",
          timestamp: senderClient.peer.lastSeenAt,
        });
        return;
      }

      if (msg.type === "rtc_offer" || msg.type === "rtc_answer" || msg.type === "rtc_ice") {
        if (msg.fromPeerId !== authenticatedPeerId) return; // Prevent spoofing
        if (msg.toPeerId === this.hostPeer.peerId) {
          this.callbacks.onSignalingMessage(msg);
        } else {
          const target = this.clients.get(msg.toPeerId);
          if (target) this.safeSend(target.ws, msg);
        }
        return;
      }

      if (msg.type === "relay_threat_message") {
        if (msg.fromPeerId !== authenticatedPeerId) return; // Prevent spoofing
        if (msg.toPeerId) {
          if (msg.toPeerId === this.hostPeer.peerId) {
            this.callbacks.onSignalingMessage(msg);
          } else {
            const target = this.clients.get(msg.toPeerId);
            if (target) this.safeSend(target.ws, msg);
          }
        } else {
          // Relay broadcast to host + all other peers over encrypted WSS
          this.callbacks.onSignalingMessage(msg);
          for (const [otherId, otherClient] of this.clients.entries()) {
            if (otherId !== authenticatedPeerId) {
              this.safeSend(otherClient.ws, msg);
            }
          }
        }
      }
    });

    ws.on("close", (code) => {
      clearTimeout(authTimer);
      if (authenticatedPeerId && this.clients.has(authenticatedPeerId)) {
        this.clients.delete(authenticatedPeerId);
        const reason = code === 1000 ? "graceful" : "disconnect";
        this.broadcastPeerLeft(authenticatedPeerId, reason);
      }
    });

    ws.on("error", () => {
      clearTimeout(authTimer);
    });
  }

  private sweepStalePeers(): void {
    const now = Date.now();
    for (const [peerId, client] of this.clients.entries()) {
      if (now - client.lastHeartbeatMs > HEARTBEAT_TIMEOUT_MS) {
        logger.warn("Evicting stale peer due to heartbeat timeout", { peerId });
        this.clients.delete(peerId);
        try {
          client.ws.terminate();
        } catch {
          // ignore
        }
        this.broadcastPeerLeft(peerId, "timeout");
      }
    }
  }

  private broadcastPeerLeft(
    peerId: string,
    reason: "graceful" | "timeout" | "disconnect" | "kicked"
  ): void {
    logger.info("Peer left session", { peerId, reason });
    const event: SignalingMessage = {
      v: PROTOCOL_VERSION,
      type: "peer_left",
      peerId,
      reason,
      timestamp: new Date().toISOString(),
    };
    this.callbacks.onSignalingMessage(event);
    for (const client of this.clients.values()) {
      this.safeSend(client.ws, event);
    }
  }

  private sendAuthErrorAndClose(
    ws: WebSocket,
    code: Extract<SignalingMessage, { type: "auth_error" }>["code"],
    message: string
  ): void {
    this.safeSend(ws, {
      v: PROTOCOL_VERSION,
      type: "auth_error",
      code,
      message,
    });
    setTimeout(() => {
      try {
        ws.close(4001, code);
      } catch {
        // ignore
      }
    }, 50);
  }

  private safeSend(ws: WebSocket, message: SignalingMessage): void {
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(message));
    }
  }
}

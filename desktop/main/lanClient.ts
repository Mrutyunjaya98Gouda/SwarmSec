/**
 * Joiner LAN Encrypted WebSocket (`wss://`) Signaling Client.
 *
 * Security invariants:
 * - Enforces encrypted `wss://` transport and rejects plaintext `ws://` URLs.
 * - Verifies the Host's self-signed X.509 certificate SHA-256 fingerprint against
 *   the invite-embedded pin BEFORE sending `auth_response` or the invite secret.
 * - Runs in Electron's Main Process so private keys never cross into the renderer.
 */

import crypto from "node:crypto";
import type tls from "node:tls";
import { WebSocket } from "ws";
import type { ConnectionState } from "../shared/events";
import {
  HEARTBEAT_INTERVAL_MS,
  HEARTBEAT_TIMEOUT_MS,
  joinProof,
  parseInviteToken,
  parseSignalingMessage,
  PROTOCOL_VERSION,
  reconnectDelayMs,
  TERMINAL_JOIN_ERRORS,
  type SessionPeer,
  type SignalingMessage,
} from "../shared/protocol";
import type { RegistrarCredential } from "../shared/registrar";
import type { IdentityKeyStore } from "./keyStore";
import { createLogger } from "./logger";

const DEFAULT_CONNECT_TIMEOUT_MS = 8_000;
const logger = createLogger("LanClient");

export interface JoinResult {
  sessionId: string;
  hostPeerId: string;
  peers: SessionPeer[];
  maxDirectMeshPeers: number;
}

export interface LanClientCallbacks {
  onSignalingMessage: (msg: SignalingMessage) => void;
  onStateChange: (state: ConnectionState, detail?: string) => void;
  getLocalRegistrarCredential?: () => RegistrarCredential | undefined;
}

export function normalizeHostWssUrl(rawAddress: string): string {
  const trimmed = rawAddress.trim();
  if (!trimmed) {
    throw new Error("Host address is required (e.g. 192.168.1.42:9443).");
  }
  if (/^ws:\/\//i.test(trimmed)) {
    throw new Error(
      "Plaintext ws:// is disabled; SwarmSec requires encrypted wss:// LAN transport."
    );
  }
  const withScheme = /^wss:\/\//i.test(trimmed) ? trimmed : `wss://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error("Invalid host address format. Use host:port (e.g. 192.168.1.42:9443).");
  }
  if (parsed.protocol !== "wss:") {
    throw new Error("Host address must use wss:// (or host:port which upgrades to wss://).");
  }
  if (!parsed.port) {
    parsed.port = "9443";
  }
  return parsed.toString();
}

export function verifyPinnedPeerCertificate(
  ws: WebSocket,
  expectedFingerprintHex: string
): boolean {
  const sock = (ws as unknown as { _socket?: tls.TLSSocket })._socket;
  if (!sock || typeof sock.getPeerX509Certificate !== "function") {
    return false;
  }
  const cert = sock.getPeerX509Certificate();
  if (!cert || !cert.raw) {
    return false;
  }
  const actualHex = crypto.createHash("sha256").update(cert.raw).digest("hex");
  const actualBuf = Buffer.from(actualHex, "hex");
  const expectedBuf = Buffer.from(expectedFingerprintHex, "hex");
  return actualBuf.length === 32 && expectedBuf.length === 32 && crypto.timingSafeEqual(actualBuf, expectedBuf);
}

export class LanSignalingClient {
  private ws: WebSocket | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private lastAckMs = 0;
  private lastParams: { hostAddress: string; inviteCode: string } | null = null;
  private intentionalClose = false;
  /** Only a session that once worked is worth reconnecting to without being asked. */
  private wasConnected = false;
  private reconnectAttempt = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly keyStore: IdentityKeyStore;
  private readonly callbacks: LanClientCallbacks;

  constructor(keyStore: IdentityKeyStore, callbacks: LanClientCallbacks) {
    this.keyStore = keyStore;
    this.callbacks = callbacks;
  }

  public isConnected(): boolean {
    return this.ws !== null && this.ws.readyState === WebSocket.OPEN;
  }

  public async connect(
    hostAddress: string,
    inviteCode: string,
    options: { connectTimeoutMs?: number } = {}
  ): Promise<JoinResult> {
    this.wasConnected = false;
    this.reconnectAttempt = 0;
    return this.open(hostAddress, inviteCode, options);
  }

  private async open(
    hostAddress: string,
    inviteCode: string,
    options: { connectTimeoutMs?: number } = {}
  ): Promise<JoinResult> {
    await this.disconnect();

    const wssUrl = normalizeHostWssUrl(hostAddress);
    const parsedInvite = parseInviteToken(inviteCode);
    if (!parsedInvite.ok) {
      this.callbacks.onStateChange("error", parsedInvite.error);
      throw new Error(`INVALID_INVITE: ${parsedInvite.error}`);
    }

    const timeoutMs = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
    this.lastParams = { hostAddress, inviteCode: parsedInvite.normalizedToken };
    this.intentionalClose = false;
    this.callbacks.onStateChange("connecting", "Establishing TLS 1.3 connection to LAN host...");

    const identity = this.keyStore.getSummary();

    return new Promise<JoinResult>((resolve, reject) => {
      let settled = false;
      let pinVerified = false;

      // Ephemeral self-signed certs cannot rely on system CAs; we enforce explicit
      // SHA-256 certificate pinning against the invite token before sending credentials.
      const ws = new WebSocket(wssUrl, {
        handshakeTimeout: timeoutMs,
        rejectUnauthorized: false,
      });
      this.ws = ws;

      const failPinMismatch = () => {
        if (settled) return;
        settled = true;
        this.intentionalClose = true;
        clearTimeout(timeout);
        try {
          ws.terminate();
        } catch {
          // ignore
        }
        const msg =
          "TLS_PIN_MISMATCH: Host TLS certificate fingerprint did not match the invite pin (possible LAN MITM or stale invite).";
        this.callbacks.onStateChange("error", msg);
        reject(new Error(msg));
      };

      const timeout = setTimeout(() => {
        if (!settled) {
          settled = true;
          try {
            ws.terminate();
          } catch {
            // ignore
          }
          const msg = "Connection timed out. Verify host IP, port, and firewall rules.";
          this.callbacks.onStateChange("error", msg);
          reject(new Error(msg));
        }
      }, timeoutMs);

      ws.on("open", () => {
        if (!verifyPinnedPeerCertificate(ws, parsedInvite.certFingerprintHex)) {
          failPinMismatch();
          return;
        }
        pinVerified = true;
      });

      ws.on("message", (raw) => {
        if (!pinVerified && !verifyPinnedPeerCertificate(ws, parsedInvite.certFingerprintHex)) {
          failPinMismatch();
          return;
        }
        pinVerified = true;

        const buf = typeof raw === "string" ? raw : new Uint8Array(raw as Buffer);
        const parsed = parseSignalingMessage(buf);
        if (!parsed.ok) {
          logger.warn("Ignored malformed message from host", { error: parsed.error });
          return;
        }
        const msg = parsed.data;

        if (msg.type === "auth_challenge") {
          const nonceSignature = this.keyStore.signCanonical(
            joinProof({
              nonce: msg.nonce,
              sessionId: msg.sessionId,
              peerId: identity.peerId,
              hostPeerId: msg.hostPeerId,
              channel: parsedInvite.certFingerprintHex,
            })
          );
          const registrarCredential = this.callbacks.getLocalRegistrarCredential?.();
          this.safeSend({
            v: PROTOCOL_VERSION,
            type: "auth_response",
            inviteCode: parsedInvite.normalizedToken,
            peerId: identity.peerId,
            publicKeyB64: identity.publicKeyB64,
            nonceSignature,
            ...(registrarCredential ? { registrarCredential } : {}),
          });
          return;
        }

        if (msg.type === "auth_ok" && !settled) {
          settled = true;
          clearTimeout(timeout);
          this.wasConnected = true;
          this.reconnectAttempt = 0;
          this.lastAckMs = Date.now();
          this.startHeartbeat(identity.peerId);
          this.callbacks.onStateChange("connected", "Authenticated on encrypted WSS LAN session");
          this.callbacks.onSignalingMessage(msg);
          resolve({
            sessionId: msg.sessionId,
            hostPeerId: msg.hostPeerId,
            peers: msg.peers,
            maxDirectMeshPeers: msg.maxDirectMeshPeers,
          });
          return;
        }

        if (msg.type === "auth_error" && !settled) {
          settled = true;
          clearTimeout(timeout);
          if (TERMINAL_JOIN_ERRORS.has(msg.code)) this.intentionalClose = true;
          this.callbacks.onStateChange("error", msg.message);
          reject(new Error(`${msg.code}: ${msg.message}`));
          return;
        }

        if (msg.type === "heartbeat_ack") {
          this.lastAckMs = Date.now();
          return;
        }

        if (msg.type === "host_shutdown") {
          this.intentionalClose = true;
          this.stopHeartbeat();
          this.callbacks.onSignalingMessage(msg);
          this.callbacks.onStateChange("disconnected", msg.reason || "Host shut down the session");
          return;
        }

        this.callbacks.onSignalingMessage(msg);
      });

      ws.on("error", (err) => {
        if (!settled) {
          settled = true;
          clearTimeout(timeout);
          const friendly = `Unable to reach host (${err.message}). Check LAN IP, port, and firewall.`;
          this.callbacks.onStateChange("error", friendly);
          reject(new Error(friendly));
        }
      });

      ws.on("close", () => {
        this.stopHeartbeat();
        if (this.ws === ws) {
          this.ws = null;
        }
        if (!settled) {
          settled = true;
          clearTimeout(timeout);
          const msg = "Connection closed before authentication completed.";
          this.callbacks.onStateChange("error", msg);
          reject(new Error(msg));
        }
        if (!this.intentionalClose && this.wasConnected) this.scheduleReconnect();
      });
    });
  }

  public async reconnect(): Promise<JoinResult> {
    if (!this.lastParams) {
      throw new Error("No previous session to reconnect to.");
    }
    this.callbacks.onStateChange("reconnecting", "Reconnecting to LAN host...");
    return this.connect(this.lastParams.hostAddress, this.lastParams.inviteCode);
  }

  private scheduleReconnect(): void {
    const delay = reconnectDelayMs(this.reconnectAttempt);
    if (delay === null || !this.lastParams) {
      this.callbacks.onStateChange("disconnected", "Connection to host was lost.");
      return;
    }
    this.reconnectAttempt += 1;
    this.callbacks.onStateChange(
      "reconnecting",
      `Connection to host was lost. Attempt ${this.reconnectAttempt} starts in ${delay / 1000} s.`
    );
    const { hostAddress, inviteCode } = this.lastParams;
    this.reconnectTimer = setTimeout(() => {
      this.open(hostAddress, inviteCode).catch((error: Error) => {
        logger.warn("Could not reconnect", { error: error.message });
      });
    }, delay);
  }

  public send(message: SignalingMessage): void {
    this.safeSend(message);
  }

  public async disconnect(): Promise<void> {
    this.intentionalClose = true;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
    this.stopHeartbeat();
    if (this.ws) {
      const sock = this.ws;
      this.ws = null;
      await new Promise<void>((resolve) => {
        if (sock.readyState === WebSocket.CLOSED) {
          resolve();
          return;
        }
        sock.once("close", () => resolve());
        try {
          sock.close(1000, "Client left session");
        } catch {
          resolve();
        }
      });
    }
  }

  private startHeartbeat(peerId: string): void {
    this.stopHeartbeat();
    this.heartbeatTimer = setInterval(() => {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
      if (Date.now() - this.lastAckMs > HEARTBEAT_TIMEOUT_MS) {
        logger.warn("Host heartbeat timeout detected");
        try {
          this.ws.terminate();
        } catch {
          // ignore
        }
        return;
      }
      this.safeSend({
        v: PROTOCOL_VERSION,
        type: "heartbeat",
        peerId,
        timestamp: new Date().toISOString(),
      });
    }, HEARTBEAT_INTERVAL_MS);
  }

  private stopHeartbeat(): void {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  private safeSend(message: SignalingMessage): void {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(message));
    }
  }
}

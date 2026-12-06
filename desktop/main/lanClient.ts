/**
 * Joiner LAN WebSocket Signaling Client.
 *
 * Runs in Electron's Main Process so invite codes and Ed25519 challenge signing
 * never expose private keys to the renderer.
 */

import { WebSocket } from "ws";
import type { ConnectionState } from "../shared/events";
import {
  HEARTBEAT_INTERVAL_MS,
  HEARTBEAT_TIMEOUT_MS,
  parseSignalingMessage,
  PROTOCOL_VERSION,
  type SessionPeer,
  type SignalingMessage,
} from "../shared/protocol";
import type { IdentityKeyStore } from "./keyStore";
import { createLogger } from "./logger";

const CONNECT_TIMEOUT_MS = 8_000;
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
}

export function normalizeHostWsUrl(rawAddress: string): string {
  const trimmed = rawAddress.trim();
  if (!trimmed) {
    throw new Error("Host address is required (e.g. 192.168.1.42:9443).");
  }
  const withScheme = /^wss?:\/\//i.test(trimmed) ? trimmed : `ws://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error("Invalid host address format. Use host:port (e.g. 192.168.1.42:9443).");
  }
  if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") {
    throw new Error("Host address must use ws:// or wss://.");
  }
  if (!parsed.port) {
    parsed.port = "9443";
  }
  return parsed.toString();
}

export class LanSignalingClient {
  private ws: WebSocket | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private lastAckMs = 0;
  private lastParams: { hostAddress: string; inviteCode: string } | null = null;
  private intentionalClose = false;
  private readonly keyStore: IdentityKeyStore;
  private readonly callbacks: LanClientCallbacks;

  constructor(keyStore: IdentityKeyStore, callbacks: LanClientCallbacks) {
    this.keyStore = keyStore;
    this.callbacks = callbacks;
  }

  public isConnected(): boolean {
    return this.ws !== null && this.ws.readyState === WebSocket.OPEN;
  }

  public async connect(hostAddress: string, inviteCode: string): Promise<JoinResult> {
    await this.disconnect();

    const wsUrl = normalizeHostWsUrl(hostAddress);
    const cleanedInvite = inviteCode.trim().toUpperCase();
    if (!cleanedInvite) {
      throw new Error("Session invite code is required.");
    }

    this.lastParams = { hostAddress, inviteCode: cleanedInvite };
    this.intentionalClose = false;
    this.callbacks.onStateChange("connecting", "Connecting to LAN host...");

    const identity = this.keyStore.getSummary();

    return new Promise<JoinResult>((resolve, reject) => {
      let settled = false;
      const ws = new WebSocket(wsUrl, { handshakeTimeout: CONNECT_TIMEOUT_MS });
      this.ws = ws;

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
      }, CONNECT_TIMEOUT_MS);

      ws.on("message", (raw) => {
        const buf = typeof raw === "string" ? raw : new Uint8Array(raw as Buffer);
        const parsed = parseSignalingMessage(buf);
        if (!parsed.ok) {
          logger.warn("Ignored malformed message from host", { error: parsed.error });
          return;
        }
        const msg = parsed.data;

        if (msg.type === "auth_challenge") {
          const nonceSignature = this.keyStore.signCanonical({
            nonce: msg.nonce,
            sessionId: msg.sessionId,
            peerId: identity.peerId,
          });
          this.safeSend({
            v: PROTOCOL_VERSION,
            type: "auth_response",
            inviteCode: cleanedInvite,
            peerId: identity.peerId,
            publicKeyB64: identity.publicKeyB64,
            nonceSignature,
          });
          return;
        }

        if (msg.type === "auth_ok" && !settled) {
          settled = true;
          clearTimeout(timeout);
          this.lastAckMs = Date.now();
          this.startHeartbeat(identity.peerId);
          this.callbacks.onStateChange("connected", "Authenticated on LAN session");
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
          this.intentionalClose = true;
          this.callbacks.onStateChange("error", msg.message);
          reject(new Error(`${msg.code}: ${msg.message}`));
          return;
        }

        if (msg.type === "heartbeat_ack") {
          this.lastAckMs = Date.now();
          return;
        }

        if (msg.type === "host_shutdown") {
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
        } else if (!this.intentionalClose) {
          this.callbacks.onStateChange("disconnected", "Connection to host was lost.");
        }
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

  public send(message: SignalingMessage): void {
    this.safeSend(message);
  }

  public async disconnect(): Promise<void> {
    this.intentionalClose = true;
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
        this.callbacks.onStateChange("disconnected", "Host did not respond to heartbeat.");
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

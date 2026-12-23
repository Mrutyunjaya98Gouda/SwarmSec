/**
 * SwarmSec Host-Blind E2EE WebSocket Relay Server.
 *
 * Responsibilities:
 * - Routes opaque AES-256-GCM frames between authenticated room participants.
 * - NEVER holds invite secrets, group keys, private keys, or plaintext CTI payloads.
 * - Enforces Ed25519 host room binding, per-peer admission gating, anti-spoofing
 *   (`fromPeerId`), 64 KiB max frame size, per-IP connection rate limits,
 *   per-socket message rate limits, max rooms, and idle room expiry.
 */

import http from "node:http";
import https from "node:https";
import type { AddressInfo } from "node:net";
import { WebSocket, WebSocketServer } from "ws";
import {
  derivePeerId,
  MAX_RELAY_FRAME_BYTES,
  parseRelayWireMessage,
  RELAY_PROTOCOL_VERSION,
  verifyCanonicalEd25519,
  type RelayWireMessage,
} from "./protocol";

export interface RelayServerOptions {
  port?: number;
  bindHost?: string;
  tls?: {
    key: string | Buffer;
    cert: string | Buffer;
  };
  trustProxy?: boolean;
  /** Header in which the proxy puts the client's address. Used only with trustProxy. */
  clientIpHeader?: string;
  maxRooms?: number;
  maxPeersPerRoom?: number;
  maxConnectionsPerMinutePerIp?: number;
  maxMessagesPerSecondPerSocket?: number;
  idleRoomTtlMs?: number;
  maxRoomAgeMs?: number;
  /** Optional read-only inspection callback for test assertions (e.g., verifying ciphertext opacity). */
  onRawFrame?: (rawText: string, meta: { roomId?: string; peerId?: string }) => void;
}

interface RoomPeerEntry {
  peerId: string;
  ws: WebSocket;
  admitted: boolean;
  joinedAtMs: number;
}

interface RelayRoom {
  roomId: string;
  hostPeerId: string;
  hostPublicKeyB64: string;
  hostWs: WebSocket;
  createdAtMs: number;
  lastActivityMs: number;
  peers: Map<string, RoomPeerEntry>; // peerId -> entry (excludes host)
}

interface SocketContext {
  ip: string;
  role: "unbound" | "host" | "peer";
  roomId?: string;
  peerId?: string;
  admitted: boolean;
  msgTimestamps: number[];
  lastSeenMs: number;
}

const MAX_CLOCK_SKEW_MS = 2 * 60_000;
const SWEEP_INTERVAL_MS = 15_000;
/** Clients send a heartbeat every 5 s. After this silence their place may be taken over. */
const PEER_SILENT_MS = 15_000;
/** Hosts of version 0.3 send a ping only every 15 s. */
const SILENT_SOCKET_MS = 45_000;

export class SwarmSecRelayServer {
  private server: http.Server | https.Server | null = null;
  private wss: WebSocketServer | null = null;
  private rooms = new Map<string, RelayRoom>();
  private socketCtx = new WeakMap<WebSocket, SocketContext>();
  private connAttemptsByIp = new Map<string, number[]>();
  private sweepTimer: ReturnType<typeof setInterval> | null = null;
  private boundPort = 0;

  private readonly maxRooms: number;
  private readonly maxPeersPerRoom: number;
  private readonly maxConnPerMin: number;
  private readonly maxMsgPerSec: number;
  private readonly idleRoomTtlMs: number;
  private readonly maxRoomAgeMs: number;
  private readonly trustProxy: boolean;
  private readonly clientIpHeader: string;
  private readonly tls?: { key: string | Buffer; cert: string | Buffer };
  private readonly onRawFrame?: (
    rawText: string,
    meta: { roomId?: string; peerId?: string }
  ) => void;

  constructor(options: RelayServerOptions = {}) {
    this.maxRooms = options.maxRooms ?? 500;
    this.maxPeersPerRoom = options.maxPeersPerRoom ?? 32;
    this.maxConnPerMin = options.maxConnectionsPerMinutePerIp ?? 30;
    this.maxMsgPerSec = options.maxMessagesPerSecondPerSocket ?? 30;
    this.idleRoomTtlMs = options.idleRoomTtlMs ?? 60 * 60_000;
    this.maxRoomAgeMs = options.maxRoomAgeMs ?? 24 * 60 * 60_000;
    this.trustProxy = Boolean(options.trustProxy);
    this.clientIpHeader = (options.clientIpHeader || "x-forwarded-for").toLowerCase();
    this.tls = options.tls;
    this.onRawFrame = options.onRawFrame;
  }

  public get port(): number {
    return this.boundPort;
  }

  public getStats(): { activeRooms: number; activeConnections: number } {
    return {
      activeRooms: this.rooms.size,
      activeConnections: this.wss?.clients.size ?? 0,
    };
  }

  public async start(port = 8443, bindHost = "0.0.0.0"): Promise<{ port: number; url: string }> {
    if (this.server || this.wss) {
      await this.stop();
    }

    const requestHandler = (req: http.IncomingMessage, res: http.ServerResponse) => {
      if (req.method === "GET" && req.url === "/healthz") {
        const stats = this.getStats();
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "ok", ...stats }));
        return;
      }
      res.writeHead(426, { "Content-Type": "text/plain" });
      res.end("SwarmSec Host-Blind Relay requires an encrypted WebSocket (wss://) upgrade.");
    };

    const server = this.tls
      ? https.createServer(
          { key: this.tls.key, cert: this.tls.cert, minVersion: "TLSv1.2" },
          requestHandler
        )
      : http.createServer(requestHandler);

    const wss = new WebSocketServer({
      server,
      maxPayload: MAX_RELAY_FRAME_BYTES,
    });

    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const onError = (err: Error) => {
        if (settled) return;
        settled = true;
        wss.close();
        server.close();
        reject(err);
      };
      server.once("error", onError);
      wss.once("error", onError);
      server.listen(port, bindHost, () => {
        if (settled) return;
        settled = true;
        server.off("error", onError);
        wss.off("error", onError);
        const addr = server.address() as AddressInfo | null;
        this.boundPort = addr?.port ?? port;
        resolve();
      });
    });

    this.server = server;
    this.wss = wss;

    wss.on("connection", (ws, req) => this.handleConnection(ws, req));

    this.sweepTimer = setInterval(() => this.sweepIdleRooms(), SWEEP_INTERVAL_MS);
    this.sweepTimer.unref();

    const scheme = this.tls ? "wss" : "ws";
    const hostDisplay = bindHost === "0.0.0.0" ? "127.0.0.1" : bindHost;
    return { port: this.boundPort, url: `${scheme}://${hostDisplay}:${this.boundPort}` };
  }

  public async stop(): Promise<void> {
    if (this.sweepTimer) {
      clearInterval(this.sweepTimer);
      this.sweepTimer = null;
    }

    for (const room of this.rooms.values()) {
      this.teardownRoom(room, "Relay server shutting down");
    }
    this.rooms.clear();

    const wss = this.wss;
    this.wss = null;
    if (wss) {
      for (const client of wss.clients) {
        try {
          client.terminate();
        } catch {
          // ignore
        }
      }
      await new Promise<void>((resolve) => wss.close(() => resolve()));
    }

    const server = this.server;
    this.server = null;
    if (server) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
    this.boundPort = 0;
  }

  private extractClientIp(req: http.IncomingMessage): string {
    if (this.trustProxy) {
      const forwarded = req.headers[this.clientIpHeader];
      if (typeof forwarded === "string" && forwarded.trim().length > 0) {
        return forwarded.split(",")[0].trim();
      }
    }
    return req.socket.remoteAddress ?? "unknown";
  }

  private checkConnectionRateLimit(ip: string): boolean {
    const now = Date.now();
    const recent = (this.connAttemptsByIp.get(ip) ?? []).filter((ts) => now - ts < 60_000);
    if (recent.length >= this.maxConnPerMin) {
      this.connAttemptsByIp.set(ip, recent);
      return false;
    }
    recent.push(now);
    this.connAttemptsByIp.set(ip, recent);
    return true;
  }

  private checkMessageRateLimit(ctx: SocketContext): boolean {
    const now = Date.now();
    const windowMs = 1_000;
    ctx.msgTimestamps = ctx.msgTimestamps.filter((ts) => now - ts < windowMs);
    // The host writes to every member when somebody comes or leaves, for example the new key.
    const members = ctx.role === "host" ? (this.rooms.get(ctx.roomId ?? "")?.peers.size ?? 0) : 0;
    // Allow 2x burst over 1s average
    if (ctx.msgTimestamps.length >= this.maxMsgPerSec * 2 * (members + 1)) {
      return false;
    }
    ctx.msgTimestamps.push(now);
    ctx.lastSeenMs = now;
    return true;
  }

  private sendJson(ws: WebSocket, msg: RelayWireMessage): void {
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(msg));
    }
  }

  private sendError(
    ws: WebSocket,
    code: Extract<RelayWireMessage, { type: "relay_error" }>["code"],
    message: string
  ): void {
    this.sendJson(ws, {
      v: RELAY_PROTOCOL_VERSION,
      type: "relay_error",
      code,
      message,
    });
  }

  private handleConnection(ws: WebSocket, req: http.IncomingMessage): void {
    const ip = this.extractClientIp(req);
    if (!this.checkConnectionRateLimit(ip)) {
      this.sendError(ws, "RATE_LIMITED", "Too many connections from this IP. Try again shortly.");
      ws.close(1008, "RATE_LIMITED");
      return;
    }

    const ctx: SocketContext = {
      ip,
      role: "unbound",
      admitted: false,
      msgTimestamps: [],
      lastSeenMs: Date.now(),
    };
    this.socketCtx.set(ws, ctx);

    ws.on("message", (raw) => {
      if (!this.checkMessageRateLimit(ctx)) {
        this.sendError(ws, "RATE_LIMITED", "Message rate limit exceeded.");
        return;
      }

      const buf = raw as Buffer; // the default "binaryType" of ws

      if (this.onRawFrame) {
        this.onRawFrame(buf.toString("utf8"), { roomId: ctx.roomId, peerId: ctx.peerId });
      }

      const parsed = parseRelayWireMessage(buf);
      if (!parsed.ok) {
        this.sendError(ws, "INVALID_FRAME", parsed.error);
        return;
      }

      this.routeMessage(ws, ctx, parsed.data);
    });

    ws.on("close", () => this.handleDisconnect(ws, ctx));
    ws.on("error", () => this.handleDisconnect(ws, ctx));
  }

  private routeMessage(ws: WebSocket, ctx: SocketContext, msg: RelayWireMessage): void {
    switch (msg.type) {
      case "relay_ping": {
        this.sendJson(ws, {
          v: RELAY_PROTOCOL_VERSION,
          type: "relay_pong",
          timestamp: new Date().toISOString(),
        });
        return;
      }

      case "relay_create_room": {
        if (ctx.role !== "unbound") {
          this.sendError(ws, "INVALID_FRAME", "Socket is already bound to a room.");
          return;
        }
        if (derivePeerId(msg.hostPublicKeyB64) !== msg.hostPeerId) {
          this.sendError(ws, "UNAUTHORIZED", "Host peerId does not match Ed25519 public key.");
          return;
        }
        const tsMs = Date.parse(msg.timestamp);
        if (!Number.isFinite(tsMs) || Math.abs(Date.now() - tsMs) > MAX_CLOCK_SKEW_MS) {
          this.sendError(ws, "UNAUTHORIZED", "Room creation timestamp outside allowed clock skew.");
          return;
        }
        const sigValid = verifyCanonicalEd25519(
          {
            type: "relay_create_room",
            roomId: msg.roomId,
            hostPeerId: msg.hostPeerId,
            hostX25519PubB64: msg.hostX25519PubB64,
            timestamp: msg.timestamp,
          },
          msg.signature,
          msg.hostPublicKeyB64
        );
        if (!sigValid) {
          this.sendError(ws, "UNAUTHORIZED", "Invalid Ed25519 signature on room creation.");
          return;
        }

        const existing = this.rooms.get(msg.roomId);
        if (existing && existing.hostPublicKeyB64 !== msg.hostPublicKeyB64) {
          this.sendError(ws, "ROOM_EXISTS", "Room ID already active.");
          return;
        }
        if (existing) {
          // The host lost its connection and is back before this server noticed.
          this.teardownRoom(existing, "The host has reconnected");
          this.rooms.delete(existing.roomId);
          existing.hostWs.terminate();
        } else if (this.rooms.size >= this.maxRooms) {
          this.sendError(ws, "SERVER_BUSY", "Relay room capacity reached. Try again later.");
          return;
        }

        const now = Date.now();
        const room: RelayRoom = {
          roomId: msg.roomId,
          hostPeerId: msg.hostPeerId,
          hostPublicKeyB64: msg.hostPublicKeyB64,
          hostWs: ws,
          createdAtMs: now,
          lastActivityMs: now,
          peers: new Map(),
        };
        this.rooms.set(msg.roomId, room);
        ctx.role = "host";
        ctx.roomId = msg.roomId;
        ctx.peerId = msg.hostPeerId;
        ctx.admitted = true;

        this.sendJson(ws, {
          v: RELAY_PROTOCOL_VERSION,
          type: "relay_room_created",
          roomId: msg.roomId,
          expiresAt: new Date(now + this.maxRoomAgeMs).toISOString(),
        });
        return;
      }

      case "relay_join_room": {
        if (ctx.role !== "unbound") {
          this.sendError(ws, "INVALID_FRAME", "Socket is already bound to a room.");
          return;
        }
        const room = this.rooms.get(msg.roomId);
        if (!room || room.hostWs.readyState !== WebSocket.OPEN) {
          this.sendError(ws, "ROOM_NOT_FOUND", "Room not found or host is offline.");
          ws.close(1008, "ROOM_NOT_FOUND");
          return;
        }
        if (msg.peerId === room.hostPeerId) {
          this.sendError(ws, "UNAUTHORIZED", "Peer ID collides with room host.");
          ws.close(1008, "UNAUTHORIZED");
          return;
        }
        // Capacity includes host (+1)
        if (room.peers.size + 1 >= this.maxPeersPerRoom && !room.peers.has(msg.peerId)) {
          this.sendError(
            ws,
            "ROOM_FULL",
            `Room reached maximum capacity (${this.maxPeersPerRoom} including host).`
          );
          ws.close(1008, "ROOM_FULL");
          return;
        }

        // Replace stale un-admitted or duplicate socket for same peerId cleanly
        const existing = room.peers.get(msg.peerId);
        if (existing && existing.ws !== ws) {
          // Joining needs only the room and peer ID, so it must not throw out a member
          // who is still there. A member who lost the connection gets back in soon.
          const lastSeenMs = this.socketCtx.get(existing.ws)?.lastSeenMs ?? 0;
          if (
            existing.admitted &&
            existing.ws.readyState === WebSocket.OPEN &&
            Date.now() - lastSeenMs < PEER_SILENT_MS
          ) {
            this.sendError(ws, "SERVER_BUSY", "This peer is still connected. Try again shortly.");
            ws.close(1013, "PEER_CONNECTED");
            return;
          }
          try {
            existing.ws.close(1000, "Replaced by new connection");
          } catch {
            // ignore
          }
        }

        room.lastActivityMs = Date.now();
        room.peers.set(msg.peerId, {
          peerId: msg.peerId,
          ws,
          admitted: false,
          joinedAtMs: Date.now(),
        });
        ctx.role = "peer";
        ctx.roomId = msg.roomId;
        ctx.peerId = msg.peerId;
        ctx.admitted = false;

        this.sendJson(room.hostWs, {
          v: RELAY_PROTOCOL_VERSION,
          type: "relay_peer_connecting",
          roomId: msg.roomId,
          peerId: msg.peerId,
          peerX25519PubB64: msg.peerX25519PubB64,
        });
        return;
      }

      case "relay_host_challenge": {
        if (ctx.role !== "host" || ctx.roomId !== msg.roomId) {
          this.sendError(ws, "UNAUTHORIZED", "Only the room host may send host challenges.");
          return;
        }
        const room = this.rooms.get(msg.roomId);
        const target = room?.peers.get(msg.toPeerId);
        if (!room || !target) return;
        room.lastActivityMs = Date.now();
        this.sendJson(target.ws, msg);
        return;
      }

      case "relay_admit_peer": {
        if (ctx.role !== "host" || ctx.roomId !== msg.roomId) {
          this.sendError(ws, "UNAUTHORIZED", "Only the room host may admit peers.");
          return;
        }
        const room = this.rooms.get(msg.roomId);
        const entry = room?.peers.get(msg.peerId);
        if (!room || !entry) return;
        entry.admitted = true;
        const targetCtx = this.socketCtx.get(entry.ws);
        if (targetCtx) targetCtx.admitted = true;
        room.lastActivityMs = Date.now();
        return;
      }

      case "relay_evict_peer": {
        if (ctx.role !== "host" || ctx.roomId !== msg.roomId) {
          this.sendError(ws, "UNAUTHORIZED", "Only the room host may evict peers.");
          return;
        }
        const room = this.rooms.get(msg.roomId);
        const entry = room?.peers.get(msg.peerId);
        if (!room || !entry) return;
        room.peers.delete(msg.peerId);
        this.sendError(entry.ws, "UNAUTHORIZED", msg.reason || "Evicted by host");
        try {
          entry.ws.close(1008, "EVICTED");
        } catch {
          // ignore
        }
        return;
      }

      case "relay_close_room": {
        if (ctx.role !== "host" || ctx.roomId !== msg.roomId) {
          this.sendError(ws, "UNAUTHORIZED", "Only the room host may close the room.");
          return;
        }
        const room = this.rooms.get(msg.roomId);
        if (room) {
          this.teardownRoom(room, msg.reason || "Host closed the session");
          this.rooms.delete(msg.roomId);
        }
        return;
      }

      case "relay_encrypted_frame": {
        if (ctx.role === "unbound" || ctx.roomId !== msg.roomId || !ctx.peerId) {
          this.sendError(ws, "UNAUTHORIZED", "Not bound to target room.");
          return;
        }
        const room = this.rooms.get(msg.roomId);
        if (!room) {
          this.sendError(ws, "ROOM_NOT_FOUND", "Room does not exist.");
          return;
        }
        // Prevent fromPeerId spoofing
        if (msg.fromPeerId !== ctx.peerId) {
          this.sendError(ws, "UNAUTHORIZED", "fromPeerId does not match authenticated socket.");
          return;
        }
        // An evicted or replaced socket can still send until its close completes.
        if (ctx.role === "peer" && room.peers.get(ctx.peerId)?.ws !== ws) return;

        // Un-admitted peers may ONLY send pairwise handshake frames strictly to the Host
        if (!ctx.admitted) {
          if (msg.scope !== "pairwise" || msg.toPeerId !== room.hostPeerId) {
            this.sendError(
              ws,
              "UNAUTHORIZED",
              "Un-admitted peers may only send pairwise handshake frames to the room host."
            );
            return;
          }
          room.lastActivityMs = Date.now();
          this.sendJson(room.hostWs, msg);
          return;
        }

        room.lastActivityMs = Date.now();

        // Direct unicast frame (pairwise or targeted group)
        if (msg.toPeerId) {
          if (msg.toPeerId === room.hostPeerId) {
            this.sendJson(room.hostWs, msg);
            return;
          }
          const target = room.peers.get(msg.toPeerId);
          if (target && target.ws.readyState === WebSocket.OPEN) {
            // Host may send pairwise auth_ok/auth_error to a still-pending peer;
            // peers may only message admitted peers.
            if (ctx.role === "host" || target.admitted) {
              this.sendJson(target.ws, msg);
            }
          }
          return;
        }

        // Room broadcast (must be group scope)
        if (msg.scope !== "group") {
          this.sendError(ws, "INVALID_FRAME", "Broadcast frames must use group encryption scope.");
          return;
        }

        if (ctx.role !== "host") {
          this.sendJson(room.hostWs, msg);
        }
        for (const entry of room.peers.values()) {
          if (entry.admitted && entry.peerId !== ctx.peerId) {
            this.sendJson(entry.ws, msg);
          }
        }
        return;
      }

      default:
        return;
    }
  }

  private handleDisconnect(ws: WebSocket, ctx: SocketContext): void {
    if (!ctx.roomId) return;
    const room = this.rooms.get(ctx.roomId);
    if (!room) return;

    if (ctx.role === "host" && room.hostWs === ws) {
      this.teardownRoom(room, "Host disconnected from relay");
      this.rooms.delete(ctx.roomId);
      return;
    }

    if (ctx.role === "peer" && ctx.peerId) {
      const entry = room.peers.get(ctx.peerId);
      if (entry && entry.ws === ws) {
        room.peers.delete(ctx.peerId);
        if (room.hostWs.readyState === WebSocket.OPEN) {
          this.sendJson(room.hostWs, {
            v: RELAY_PROTOCOL_VERSION,
            type: "relay_peer_disconnected",
            roomId: room.roomId,
            peerId: ctx.peerId,
          });
        }
      }
    }
  }

  private teardownRoom(room: RelayRoom, reason: string): void {
    for (const entry of room.peers.values()) {
      this.sendError(entry.ws, "HOST_OFFLINE", reason);
      try {
        entry.ws.close(1001, "HOST_OFFLINE");
      } catch {
        // ignore
      }
    }
    room.peers.clear();
  }

  private sweepIdleRooms(): void {
    const now = Date.now();
    // A computer that lost its network can't say goodbye. Its room must not stay occupied.
    for (const ws of this.wss?.clients ?? []) {
      if (now - (this.socketCtx.get(ws)?.lastSeenMs ?? 0) > SILENT_SOCKET_MS) ws.terminate();
    }
    for (const [ip, attempts] of this.connAttemptsByIp) {
      if (attempts.every((ts) => now - ts >= 60_000)) this.connAttemptsByIp.delete(ip);
    }
    for (const [roomId, room] of this.rooms.entries()) {
      const idle = now - room.lastActivityMs > this.idleRoomTtlMs;
      const expired = now - room.createdAtMs > this.maxRoomAgeMs;
      if (idle || expired) {
        this.teardownRoom(room, expired ? "Room reached maximum lifetime" : "Room expired due to inactivity");
        try {
          room.hostWs.close(1001, "ROOM_EXPIRED");
        } catch {
          // ignore
        }
        this.rooms.delete(roomId);
      }
    }
  }
}

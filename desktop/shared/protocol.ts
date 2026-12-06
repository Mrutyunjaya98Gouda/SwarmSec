/**
 * Versioned LAN signaling and relay protocol schemas (Zod validated).
 *
 * Clearly distinguishes signaling control messages from relayed CTI/mesh payloads
 * and enforces strict byte-size limits on every frame.
 */

import { z } from "zod";
import { SignedThreatMessageSchema } from "./reports";

export const PROTOCOL_VERSION = 1 as const;
export const MAX_SIGNALING_MESSAGE_BYTES = 64 * 1024; // 64 KiB
export const MAX_DIRECT_MESH_PEERS = 8; // 8*(8-1)/2 = 28 direct WebRTC data channels max
export const HEARTBEAT_INTERVAL_MS = 5_000;
export const HEARTBEAT_TIMEOUT_MS = 15_000;
export const MAX_FAILED_JOINS_PER_MINUTE = 5;

export const PeerRoleSchema = z.enum(["host", "peer"]);
export type PeerRole = z.infer<typeof PeerRoleSchema>;

export const SessionPeerSchema = z.object({
  peerId: z.string().regex(/^peer-[a-f0-9]{12}$/),
  publicKeyB64: z.string().min(32).max(128),
  role: PeerRoleSchema,
  joinedAt: z.string().datetime({ offset: true }),
  lastSeenAt: z.string().datetime({ offset: true }),
});
export type SessionPeer = z.infer<typeof SessionPeerSchema>;

export const SignalingMessageSchema = z.discriminatedUnion("type", [
  // Host -> Joiner: nonce challenge immediately upon WS connection
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("auth_challenge"),
    nonce: z.string().min(16).max(128),
    sessionId: z.string().min(8).max(64),
    hostPeerId: z.string().regex(/^peer-[a-f0-9]{12}$/),
    hostPublicKeyB64: z.string().min(32).max(128),
  }),
  // Joiner -> Host: invite code + Ed25519 signature over canonical(nonce, sessionId, peerId)
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("auth_response"),
    inviteCode: z.string().min(8).max(128),
    peerId: z.string().regex(/^peer-[a-f0-9]{12}$/),
    publicKeyB64: z.string().min(32).max(128),
    nonceSignature: z.string().min(64).max(256),
  }),
  // Host -> Joiner: authenticated admission with current verified roster
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("auth_ok"),
    sessionId: z.string().min(8).max(64),
    hostPeerId: z.string().regex(/^peer-[a-f0-9]{12}$/),
    peers: z.array(SessionPeerSchema).max(64),
    maxDirectMeshPeers: z.number().int().positive(),
  }),
  // Host -> Joiner: authentication rejected
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("auth_error"),
    code: z.enum([
      "INVALID_INVITE",
      "EXPIRED_INVITE",
      "REVOKED_INVITE",
      "INVALID_SIGNATURE",
      "DUPLICATE_PEER",
      "RATE_LIMITED",
      "SESSION_FULL",
      "PROTOCOL_ERROR",
    ]),
    message: z.string().max(240),
  }),
  // Host -> All: verified peer joined
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("peer_joined"),
    peer: SessionPeerSchema,
  }),
  // Host -> All: verified peer left or timed out
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("peer_left"),
    peerId: z.string().regex(/^peer-[a-f0-9]{12}$/),
    reason: z.enum(["graceful", "timeout", "disconnect", "kicked"]),
    timestamp: z.string().datetime({ offset: true }),
  }),
  // WebRTC Signaling (relayed strictly for peer-to-peer connection setup)
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("rtc_offer"),
    fromPeerId: z.string().regex(/^peer-[a-f0-9]{12}$/),
    toPeerId: z.string().regex(/^peer-[a-f0-9]{12}$/),
    sdp: z.string().min(10).max(32_000),
  }),
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("rtc_answer"),
    fromPeerId: z.string().regex(/^peer-[a-f0-9]{12}$/),
    toPeerId: z.string().regex(/^peer-[a-f0-9]{12}$/),
    sdp: z.string().min(10).max(32_000),
  }),
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("rtc_ice"),
    fromPeerId: z.string().regex(/^peer-[a-f0-9]{12}$/),
    toPeerId: z.string().regex(/^peer-[a-f0-9]{12}$/),
    candidate: z.string().max(2048),
    sdpMid: z.string().max(64).nullable().optional(),
    sdpMLineIndex: z.number().int().min(0).max(32).nullable().optional(),
  }),
  // Honest Host-Relayed Data Fallback (used when direct WebRTC cannot connect or peer count > cap)
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("relay_threat_message"),
    fromPeerId: z.string().regex(/^peer-[a-f0-9]{12}$/),
    toPeerId: z.string().regex(/^peer-[a-f0-9]{12}$/).optional(), // omitted = broadcast
    message: SignedThreatMessageSchema,
  }),
  // Heartbeat keep-alive
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("heartbeat"),
    peerId: z.string().regex(/^peer-[a-f0-9]{12}$/),
    timestamp: z.string().datetime({ offset: true }),
  }),
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("heartbeat_ack"),
    timestamp: z.string().datetime({ offset: true }),
  }),
  // Host -> All: graceful host session shutdown
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("host_shutdown"),
    reason: z.string().max(200),
    timestamp: z.string().datetime({ offset: true }),
  }),
]);

export type SignalingMessage = z.infer<typeof SignalingMessageSchema>;

// Data payloads sent over direct WebRTC RTCDataChannel
export const DirectChannelMessageSchema = z.discriminatedUnion("type", [
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("dc_ping"),
    timestamp: z.string().datetime({ offset: true }),
  }),
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("dc_pong"),
    timestamp: z.string().datetime({ offset: true }),
  }),
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("threat_message"),
    message: SignedThreatMessageSchema,
  }),
]);
export type DirectChannelMessage = z.infer<typeof DirectChannelMessageSchema>;

export function parseSignalingMessage(
  raw: string | Uint8Array
): { ok: true; data: SignalingMessage } | { ok: false; error: string } {
  const byteLength =
    typeof raw === "string" ? new TextEncoder().encode(raw).byteLength : raw.byteLength;
  if (byteLength > MAX_SIGNALING_MESSAGE_BYTES) {
    return {
      ok: false,
      error: `Message exceeds ${MAX_SIGNALING_MESSAGE_BYTES} byte limit (got ${byteLength}).`,
    };
  }

  let json: unknown;
  try {
    const text = typeof raw === "string" ? raw : new TextDecoder().decode(raw);
    json = JSON.parse(text);
  } catch {
    return { ok: false, error: "Malformed JSON frame." };
  }

  const parsed = SignalingMessageSchema.safeParse(json);
  if (!parsed.success) {
    return {
      ok: false,
      error: `Invalid signaling payload: ${parsed.error.issues[0]?.message ?? "schema mismatch"}`,
    };
  }

  return { ok: true, data: parsed.data };
}

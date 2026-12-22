/**
 * Versioned Wire Protocol between SwarmSec Hosts/Joiners and the Public wss:// Relay.
 *
 * Security invariants:
 * - The public relay is strictly a blind router for opaque AES-256-GCM ciphertexts.
 * - Invite secrets, STIX 2.1 payloads, SDP offers/answers, ICE candidates, and group keys
 *   NEVER appear in plaintext in any RelayWireMessage.
 * - Every frame is Zod-validated and capped at MAX_SIGNALING_MESSAGE_BYTES (64 KiB).
 */

import { z } from "zod";
import {
  MAX_SIGNALING_MESSAGE_BYTES,
  PROTOCOL_VERSION,
  SessionPeerSchema,
  SignalingMessageSchema,
} from "./protocol";

export const RELAY_PROTOCOL_VERSION = 1 as const;
export const ROOM_ID_REGEX = /^room-[a-f0-9]{24,32}$/;
export const PEER_ID_REGEX = /^peer-[a-f0-9]{12}$/;

export const EncryptedFrameScopeSchema = z.enum(["pairwise", "group"]);
export type EncryptedFrameScope = z.infer<typeof EncryptedFrameScopeSchema>;

export const RelayWireMessageSchema = z.discriminatedUnion("type", [
  // Host -> Relay: create room bound to Host's Ed25519 identity key
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_create_room"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    hostPeerId: z.string().regex(PEER_ID_REGEX),
    hostPublicKeyB64: z.string().min(32).max(128),
    hostX25519PubB64: z.string().min(32).max(128),
    timestamp: z.string().datetime({ offset: true }),
    signature: z.string().min(64).max(256),
  }),
  // Relay -> Host: room registered & active
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_room_created"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    expiresAt: z.string().datetime({ offset: true }),
  }),
  // Joiner -> Relay: request handshake with room's Host
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_join_room"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    peerId: z.string().regex(PEER_ID_REGEX),
    peerX25519PubB64: z.string().min(32).max(128),
  }),
  // Relay -> Host: un-admitted joiner requesting challenge
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_peer_connecting"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    peerId: z.string().regex(PEER_ID_REGEX),
    peerX25519PubB64: z.string().min(32).max(128),
  }),
  // Host -> Relay -> Joiner: signed X25519 handshake + pairwise-encrypted auth_challenge
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_host_challenge"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    toPeerId: z.string().regex(PEER_ID_REGEX),
    hostPeerId: z.string().regex(PEER_ID_REGEX),
    hostPublicKeyB64: z.string().min(32).max(128),
    hostX25519PubB64: z.string().min(32).max(128),
    sessionId: z.string().min(8).max(64),
    nonce: z.string().min(16).max(128),
    handshakeSignature: z.string().min(64).max(256),
    ivB64: z.string().min(12).max(32),
    ciphertextB64: z.string().min(16).max(48_000),
    tagB64: z.string().min(16).max(32),
  }),
  // Host -> Relay: admit authenticated peer into relay routing table
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_admit_peer"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    peerId: z.string().regex(PEER_ID_REGEX),
  }),
  // Host -> Relay: evict peer from relay routing table
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_evict_peer"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    peerId: z.string().regex(PEER_ID_REGEX),
    reason: z.string().max(120),
  }),
  // Opaque Host-Blind E2EE frame routed by Relay
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_encrypted_frame"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    fromPeerId: z.string().regex(PEER_ID_REGEX),
    toPeerId: z.string().regex(PEER_ID_REGEX).optional(), // omitted = broadcast (group scope only)
    scope: EncryptedFrameScopeSchema,
    keyEpoch: z.number().int().min(0).max(1_000_000),
    ivB64: z.string().min(12).max(32),
    ciphertextB64: z.string().min(16).max(56_000),
    tagB64: z.string().min(16).max(32),
  }),
  // Relay -> Host: a peer's relay socket disconnected
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_peer_disconnected"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    peerId: z.string().regex(PEER_ID_REGEX),
  }),
  // Host -> Relay: close the room cleanly
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_close_room"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    reason: z.string().max(160),
  }),
  // Keep-alive ping/pong
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_ping"),
    timestamp: z.string().datetime({ offset: true }),
  }),
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_pong"),
    timestamp: z.string().datetime({ offset: true }),
  }),
  // Relay -> Client/Host error
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_error"),
    code: z.enum([
      "ROOM_NOT_FOUND",
      "ROOM_EXISTS",
      "ROOM_FULL",
      "UNAUTHORIZED",
      "RATE_LIMITED",
      "HOST_OFFLINE",
      "INVALID_FRAME",
      "SERVER_BUSY",
    ]),
    message: z.string().max(240),
  }),
]);

export type RelayWireMessage = z.infer<typeof RelayWireMessageSchema>;

/**
 * Inner plaintext messages carried inside `relay_encrypted_frame`:
 * - Standard `SignalingMessage` (unchanged renderer/protocol contract), OR
 * - Pairwise E2EE key distribution frames (`e2ee_auth_ok`, `group_key_update`).
 */
export const E2eeAuthOkSchema = z.object({
  v: z.literal(PROTOCOL_VERSION),
  type: z.literal("e2ee_auth_ok"),
  sessionId: z.string().min(8).max(64),
  hostPeerId: z.string().regex(PEER_ID_REGEX),
  peers: z.array(SessionPeerSchema).max(64),
  maxDirectMeshPeers: z.number().int().positive(),
  groupKeyB64: z.string().min(32).max(128),
  groupKeyEpoch: z.number().int().min(1).max(1_000_000),
});
export type E2eeAuthOkMessage = z.infer<typeof E2eeAuthOkSchema>;

export const GroupKeyUpdateSchema = z.object({
  v: z.literal(PROTOCOL_VERSION),
  type: z.literal("group_key_update"),
  groupKeyB64: z.string().min(32).max(128),
  groupKeyEpoch: z.number().int().min(1).max(1_000_000),
  reason: z.string().max(160),
});
export type GroupKeyUpdateMessage = z.infer<typeof GroupKeyUpdateSchema>;

export const InnerEncryptedMessageSchema = z.union([
  SignalingMessageSchema,
  E2eeAuthOkSchema,
  GroupKeyUpdateSchema,
]);
export type InnerEncryptedMessage = z.infer<typeof InnerEncryptedMessageSchema>;

export function parseRelayWireMessage(
  raw: string | Uint8Array
): { ok: true; data: RelayWireMessage } | { ok: false; error: string } {
  const byteLength =
    typeof raw === "string" ? new TextEncoder().encode(raw).byteLength : raw.byteLength;
  if (byteLength > MAX_SIGNALING_MESSAGE_BYTES) {
    return {
      ok: false,
      error: `Relay frame exceeds ${MAX_SIGNALING_MESSAGE_BYTES} byte limit (got ${byteLength}).`,
    };
  }

  let json: unknown;
  try {
    const text = typeof raw === "string" ? raw : new TextDecoder().decode(raw);
    json = JSON.parse(text);
  } catch {
    return { ok: false, error: "Malformed JSON relay frame." };
  }

  const parsed = RelayWireMessageSchema.safeParse(json);
  if (!parsed.success) {
    return {
      ok: false,
      error: `Invalid relay payload: ${parsed.error.issues[0]?.message ?? "schema mismatch"}`,
    };
  }

  return { ok: true, data: parsed.data };
}

export function normalizeRelayWssUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new Error("Internet relay URL is required (expected wss://...).");
  }
  if (/^ws:\/\//i.test(trimmed) || /^http:\/\//i.test(trimmed)) {
    throw new Error(
      "Plaintext ws:// / http:// relay URLs are disabled; SwarmSec requires encrypted wss://."
    );
  }
  const withScheme = /^wss:\/\//i.test(trimmed)
    ? trimmed
    : /^https:\/\//i.test(trimmed)
      ? trimmed.replace(/^https:\/\//i, "wss://")
      : `wss://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error(`Invalid relay URL: "${rawUrl}".`);
  }
  if (parsed.protocol !== "wss:" || !parsed.hostname) {
    throw new Error(`Invalid relay URL: "${rawUrl}". Must use wss:// with a valid hostname.`);
  }
  return parsed.toString().replace(/\/$/, "");
}

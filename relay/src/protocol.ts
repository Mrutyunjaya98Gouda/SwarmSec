/**
 * Standalone wire schema & RFC 8785 Ed25519 verification helpers for SwarmSec Relay.
 *
 * Kept self-contained inside `relay/` so `docker build ./relay` works cleanly with
 * zero external monorepo context. Wire-compatible with `desktop/shared/relayProtocol.ts`.
 */

import crypto from "node:crypto";
import canonicalize from "canonicalize";
import { z } from "zod";

export const RELAY_PROTOCOL_VERSION = 1 as const;
export const MAX_RELAY_FRAME_BYTES = 64 * 1024;
export const ROOM_ID_REGEX = /^room-[a-f0-9]{24,32}$/;
export const PEER_ID_REGEX = /^peer-[a-f0-9]{12}$/;

export const EncryptedFrameScopeSchema = z.enum(["pairwise", "group"]);

export const RelayWireMessageSchema = z.discriminatedUnion("type", [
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
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_room_created"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    expiresAt: z.string().datetime({ offset: true }),
  }),
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_join_room"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    peerId: z.string().regex(PEER_ID_REGEX),
    peerX25519PubB64: z.string().min(32).max(128),
  }),
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_peer_connecting"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    peerId: z.string().regex(PEER_ID_REGEX),
    peerX25519PubB64: z.string().min(32).max(128),
  }),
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
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_admit_peer"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    peerId: z.string().regex(PEER_ID_REGEX),
  }),
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_evict_peer"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    peerId: z.string().regex(PEER_ID_REGEX),
    reason: z.string().max(120),
  }),
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_encrypted_frame"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    fromPeerId: z.string().regex(PEER_ID_REGEX),
    toPeerId: z.string().regex(PEER_ID_REGEX).optional(),
    scope: EncryptedFrameScopeSchema,
    keyEpoch: z.number().int().min(0).max(1_000_000),
    ivB64: z.string().min(12).max(32),
    ciphertextB64: z.string().min(16).max(56_000),
    tagB64: z.string().min(16).max(32),
  }),
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_peer_disconnected"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    peerId: z.string().regex(PEER_ID_REGEX),
  }),
  z.object({
    v: z.literal(RELAY_PROTOCOL_VERSION),
    type: z.literal("relay_close_room"),
    roomId: z.string().regex(ROOM_ID_REGEX),
    reason: z.string().max(160),
  }),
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

export function derivePeerId(publicKeyB64: string): string {
  const digest = crypto.createHash("sha256").update(publicKeyB64.trim(), "utf8").digest("hex");
  return `peer-${digest.slice(0, 12)}`;
}

export function verifyCanonicalEd25519(
  payload: unknown,
  signatureB64: string,
  publicKeyDerB64: string
): boolean {
  try {
    const canonical = canonicalize(payload);
    if (typeof canonical !== "string") return false;
    // One key must have one spelling, because peer IDs are a hash of this text.
    const keyDer = Buffer.from(publicKeyDerB64, "base64");
    if (keyDer.toString("base64") !== publicKeyDerB64) return false;
    const pubKey = crypto.createPublicKey({ key: keyDer, format: "der", type: "spki" });
    return crypto.verify(
      null,
      Buffer.from(canonical, "utf8"),
      pubKey,
      Buffer.from(signatureB64, "base64")
    );
  } catch {
    return false;
  }
}

export function parseRelayWireMessage(
  raw: string | Buffer
): { ok: true; data: RelayWireMessage } | { ok: false; error: string } {
  const bytes = typeof raw === "string" ? Buffer.byteLength(raw, "utf8") : raw.byteLength;
  if (bytes > MAX_RELAY_FRAME_BYTES) {
    return {
      ok: false,
      error: `Relay frame exceeds ${MAX_RELAY_FRAME_BYTES} byte limit (got ${bytes}).`,
    };
  }
  let parsedJson: unknown;
  try {
    const text = typeof raw === "string" ? raw : raw.toString("utf8");
    parsedJson = JSON.parse(text);
  } catch {
    return { ok: false, error: "Malformed JSON relay frame." };
  }
  const res = RelayWireMessageSchema.safeParse(parsedJson);
  if (!res.success) {
    return {
      ok: false,
      error: `Invalid relay frame: ${res.error.issues[0]?.message ?? "schema mismatch"}`,
    };
  }
  return { ok: true, data: res.data };
}

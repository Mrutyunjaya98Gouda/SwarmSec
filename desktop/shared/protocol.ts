/**
 * Versioned LAN signaling and relay protocol schemas (Zod validated).
 *
 * Clearly distinguishes signaling control messages from relayed CTI/mesh payloads
 * and enforces strict byte-size limits on every frame.
 */

import { z } from "zod";
import { PEER_ID_REGEX } from "./identity";
import { PeerRegistrarStatusSchema, RegistrarCredentialSchema } from "./registrar";
import { MessageIdSchema, SignedThreatMessageSchema } from "./reports";

/** 2: message IDs are derived from their content, peer IDs have 128 bits, joining signs the channel. */
export const PROTOCOL_VERSION = 2 as const;
export const MAX_SIGNALING_MESSAGE_BYTES = 64 * 1024; // 64 KiB
/**
 * Maximum total participants INCLUDING the host in the direct WebRTC full mesh
 * (8 * 7 / 2 = 28 pairwise DTLS data channels max).
 */
export const MAX_DIRECT_MESH_PEERS = 8;
/**
 * Maximum total participants INCLUDING the host in an encrypted Host `wss://`
 * relay session (1 host + up to 31 joiners = 32 total participants).
 */
export const MAX_SESSION_PEERS = 32;
export const HEARTBEAT_INTERVAL_MS = 5_000;
export const HEARTBEAT_TIMEOUT_MS = 15_000;

const RECONNECT_DELAYS_MS = [1_500, 3_000, 6_000, 12_000, 20_000];
/** About ten minutes. After that, somebody has to press "Reconnect". */
const MAX_RECONNECT_ATTEMPTS = 33;

/** How long to wait before this attempt (0 is the first), or null to stop trying. */
export function reconnectDelayMs(attempt: number): number | null {
  if (attempt >= MAX_RECONNECT_ATTEMPTS) return null;
  return RECONNECT_DELAYS_MS[Math.min(attempt, RECONNECT_DELAYS_MS.length - 1)];
}

/** Answers that another attempt with the same invite can't change. */
export const TERMINAL_JOIN_ERRORS: ReadonlySet<string> = new Set([
  "INVALID_INVITE",
  "EXPIRED_INVITE",
  "REVOKED_INVITE",
  "INVALID_SIGNATURE",
  "HOST_KEY_PIN_MISMATCH",
  "MISSING_CREDENTIAL",
  "INVALID_CREDENTIAL",
  "REVOKED_CREDENTIAL",
  "EXPIRED_CREDENTIAL",
]);
export const MAX_FAILED_JOINS_PER_MINUTE = 5;

const INVITE_SECRET_REGEX = /^SWARM-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/;
const BASE64URL_SHA256_REGEX = /^[A-Za-z0-9_-]{43}$/;
const INTERNET_ROOM_ID_REGEX = /^room-[a-f0-9]{24,32}$/;
const BASE64URL_GENERIC_REGEX = /^[A-Za-z0-9_-]{4,512}$/;

export type ParsedInviteToken =
  | {
      ok: true;
      secret: string;
      pinB64Url: string;
      certFingerprintHex: string;
      normalizedToken: string;
    }
  | { ok: false; error: string };

export type ParsedInternetInviteToken =
  | {
      ok: true;
      secret: string;
      roomId: string;
      hostKeyPinB64Url: string;
      hostKeyFingerprintHex: string;
      relayUrl?: string;
      normalizedToken: string;
    }
  | { ok: false; error: string };

function decodeBase64UrlToBytes(b64Url: string): Uint8Array | null {
  if (!BASE64URL_SHA256_REGEX.test(b64Url)) return null;
  const standard = b64Url.replace(/-/g, "+").replace(/_/g, "/") + "=";
  try {
    if (typeof atob === "function") {
      const bin = atob(standard);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out.length === 32 ? out : null;
    }
    const buf = Buffer.from(standard, "base64");
    return buf.length === 32 ? new Uint8Array(buf) : null;
  } catch {
    return null;
  }
}

function encodeUtf8ToBase64Url(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let base64: string;
  if (typeof btoa === "function") {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    base64 = btoa(bin);
  } else {
    base64 = Buffer.from(bytes).toString("base64");
  }
  return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeBase64UrlToUtf8(b64Url: string): string | null {
  if (!BASE64URL_GENERIC_REGEX.test(b64Url)) return null;
  const padLen = (4 - (b64Url.length % 4)) % 4;
  const standard = b64Url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  try {
    if (typeof atob === "function") {
      const bin = atob(standard);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new TextDecoder().decode(bytes);
    }
    return Buffer.from(standard, "base64").toString("utf8");
  } catch {
    return null;
  }
}

export function hexDigestToBase64Url(hexDigest: string): string {
  const clean = hexDigest.trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(clean)) {
    throw new Error("Expected 64-char hex SHA-256 digest.");
  }
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  let base64: string;
  if (typeof btoa === "function") {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    base64 = btoa(bin);
  } else {
    base64 = Buffer.from(bytes).toString("base64");
  }
  return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Parse a pinned LAN invite token: `SWARM-XXXX-XXXX-XXXX-XXXX.<43-char-base64url-sha256>`.
 * Uppercases ONLY the invite secret prefix so the case-sensitive base64url TLS pin stays intact.
 */
export function parseInviteToken(raw: string): ParsedInviteToken {
  const trimmed = raw.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 2) {
    return {
      ok: false,
      error: "Invite must include both the secret code and host TLS pin (SWARM-....<pin>).",
    };
  }
  const secret = parts[0].trim().toUpperCase();
  const pinB64Url = parts[1].trim();
  if (!INVITE_SECRET_REGEX.test(secret)) {
    return { ok: false, error: "Invalid invite secret format (expected SWARM-XXXX-XXXX-XXXX-XXXX)." };
  }
  const digestBytes = decodeBase64UrlToBytes(pinB64Url);
  if (!digestBytes) {
    return { ok: false, error: "Invalid or malformed TLS certificate pin in invite token." };
  }
  let certFingerprintHex = "";
  for (let i = 0; i < digestBytes.length; i++) {
    certFingerprintHex += digestBytes[i].toString(16).padStart(2, "0");
  }
  return {
    ok: true,
    secret,
    pinB64Url,
    certFingerprintHex,
    normalizedToken: `${secret}.${pinB64Url}`,
  };
}

/**
 * Format an Internet Relay invite token:
 * `SWARM-XXXX-XXXX-XXXX-XXXX.net.<roomId>.<43-char-host-ed25519-pin>[.<base64url-wss-relay-url>]`
 */
export function formatInternetInviteToken(params: {
  secret: string;
  roomId: string;
  hostKeyPinB64Url: string;
  relayUrl?: string;
}): string {
  const secret = params.secret.trim().toUpperCase();
  const roomId = params.roomId.trim().toLowerCase();
  const pin = params.hostKeyPinB64Url.trim();
  if (!INVITE_SECRET_REGEX.test(secret)) {
    throw new Error("Invalid invite secret format.");
  }
  if (!INTERNET_ROOM_ID_REGEX.test(roomId)) {
    throw new Error("Invalid internet room ID format.");
  }
  if (!decodeBase64UrlToBytes(pin)) {
    throw new Error("Invalid host public key SHA-256 pin.");
  }
  const base = `${secret}.net.${roomId}.${pin}`;
  if (!params.relayUrl || !params.relayUrl.trim()) {
    return base;
  }
  const trimmedRelay = params.relayUrl.trim().replace(/\/$/, "");
  if (!/^wss:\/\//i.test(trimmedRelay)) {
    throw new Error("Embedded relay URL must use encrypted wss://.");
  }
  return `${base}.${encodeUtf8ToBase64Url(trimmedRelay)}`;
}

/**
 * Parse an Internet Relay invite token (4 or 5 dot-separated parts).
 */
export function parseInternetInviteToken(raw: string): ParsedInternetInviteToken {
  const trimmed = raw.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 4 && parts.length !== 5) {
    return {
      ok: false,
      error:
        "Internet invite must have format SWARM-XXXX-XXXX-XXXX-XXXX.net.<roomId>.<hostKeyPin>[.<relayUrl>].",
    };
  }
  const secret = parts[0].trim().toUpperCase();
  const marker = parts[1].trim().toLowerCase();
  const roomId = parts[2].trim().toLowerCase();
  const hostKeyPinB64Url = parts[3].trim();

  if (!INVITE_SECRET_REGEX.test(secret)) {
    return { ok: false, error: "Invalid invite secret format (expected SWARM-XXXX-XXXX-XXXX-XXXX)." };
  }
  if (marker !== "net") {
    return { ok: false, error: "Invalid internet invite marker (expected '.net.')." };
  }
  if (!INTERNET_ROOM_ID_REGEX.test(roomId)) {
    return { ok: false, error: "Invalid internet room ID in invite token." };
  }
  const digestBytes = decodeBase64UrlToBytes(hostKeyPinB64Url);
  if (!digestBytes) {
    return { ok: false, error: "Invalid or malformed Host Ed25519 key pin in invite token." };
  }
  let hostKeyFingerprintHex = "";
  for (let i = 0; i < digestBytes.length; i++) {
    hostKeyFingerprintHex += digestBytes[i].toString(16).padStart(2, "0");
  }

  let relayUrl: string | undefined;
  if (parts.length === 5 && parts[4].trim().length > 0) {
    const decoded = decodeBase64UrlToUtf8(parts[4].trim());
    if (!decoded) {
      return { ok: false, error: "Malformed embedded relay URL in invite token." };
    }
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(decoded);
    } catch {
      return { ok: false, error: "Embedded relay URL in invite token is not a valid URL." };
    }
    if (parsedUrl.protocol !== "wss:" || !parsedUrl.hostname) {
      return {
        ok: false,
        error: "Embedded relay URL must use encrypted wss:// (plaintext ws:// is forbidden).",
      };
    }
    relayUrl = parsedUrl.toString().replace(/\/$/, "");
  }

  return {
    ok: true,
    secret,
    roomId,
    hostKeyPinB64Url,
    hostKeyFingerprintHex,
    ...(relayUrl ? { relayUrl } : {}),
    normalizedToken:
      parts.length === 5 && parts[4].trim().length > 0
        ? `${secret}.net.${roomId}.${hostKeyPinB64Url}.${parts[4].trim()}`
        : `${secret}.net.${roomId}.${hostKeyPinB64Url}`,
  };
}

export function detectInviteKind(raw: string): "internet" | "lan" | "unknown" {
  const trimmed = raw.trim();
  if (!trimmed) return "unknown";
  const parts = trimmed.split(".");
  if ((parts.length === 4 || parts.length === 5) && parts[1]?.trim().toLowerCase() === "net") {
    return "internet";
  }
  if (parts.length === 2 && INVITE_SECRET_REGEX.test(parts[0].trim().toUpperCase())) {
    return "lan";
  }
  return "unknown";
}

export const PeerRoleSchema = z.enum(["host", "peer"]);
export type PeerRole = z.infer<typeof PeerRoleSchema>;

export const SessionPeerSchema = z.object({
  peerId: z.string().regex(PEER_ID_REGEX),
  publicKeyB64: z.string().min(32).max(128),
  role: PeerRoleSchema,
  joinedAt: z.string().datetime({ offset: true }),
  lastSeenAt: z.string().datetime({ offset: true }),
  registrarCredential: RegistrarCredentialSchema.optional(),
  registrarStatus: PeerRegistrarStatusSchema.optional(),
});
export type SessionPeer = z.infer<typeof SessionPeerSchema>;

/** One message must fit into MAX_SIGNALING_MESSAGE_BYTES after the relay encryption. */
export const MAX_HISTORY_IDS = 300;
export const MAX_HISTORY_BATCH_BYTES = 24_000;

/**
 * "These are all the IDs that I have after `after` and up to `upTo`." The other peer answers with
 * what is missing there. An open end is null.
 */
const HistoryIdsFields = {
  after: MessageIdSchema.nullable(),
  upTo: MessageIdSchema.nullable(),
  ids: z.array(MessageIdSchema).max(MAX_HISTORY_IDS),
};
/** The answer comes in one or more batches. The last one has done = true. */
const HistoryBatchFields = {
  messages: z.array(SignedThreatMessageSchema).max(100),
  done: z.boolean(),
};

export const SignalingMessageSchema = z.discriminatedUnion("type", [
  // Host -> Joiner: nonce challenge immediately upon WS connection
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("auth_challenge"),
    nonce: z.string().min(16).max(128),
    sessionId: z.string().min(8).max(64),
    hostPeerId: z.string().regex(PEER_ID_REGEX),
    hostPublicKeyB64: z.string().min(32).max(128),
  }),
  // Joiner -> Host: invite token (secret + pin) + Ed25519 signature over canonical(nonce, sessionId, peerId)
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("auth_response"),
    inviteCode: z.string().min(8).max(512),
    peerId: z.string().regex(PEER_ID_REGEX),
    publicKeyB64: z.string().min(32).max(128),
    nonceSignature: z.string().min(64).max(256),
    registrarCredential: RegistrarCredentialSchema.optional(),
  }),
  // Host -> Joiner: authenticated admission with current verified roster
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("auth_ok"),
    sessionId: z.string().min(8).max(64),
    hostPeerId: z.string().regex(PEER_ID_REGEX),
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
      "TLS_PIN_MISMATCH",
      "HOST_KEY_PIN_MISMATCH",
      "MISSING_CREDENTIAL",
      "INVALID_CREDENTIAL",
      "REVOKED_CREDENTIAL",
      "EXPIRED_CREDENTIAL",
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
    peerId: z.string().regex(PEER_ID_REGEX),
    reason: z.enum(["graceful", "timeout", "disconnect", "kicked"]),
    timestamp: z.string().datetime({ offset: true }),
  }),
  // WebRTC Signaling (relayed strictly for peer-to-peer connection setup)
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("rtc_offer"),
    fromPeerId: z.string().regex(PEER_ID_REGEX),
    toPeerId: z.string().regex(PEER_ID_REGEX),
    sdp: z.string().min(10).max(32_000),
  }),
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("rtc_answer"),
    fromPeerId: z.string().regex(PEER_ID_REGEX),
    toPeerId: z.string().regex(PEER_ID_REGEX),
    sdp: z.string().min(10).max(32_000),
  }),
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("rtc_ice"),
    fromPeerId: z.string().regex(PEER_ID_REGEX),
    toPeerId: z.string().regex(PEER_ID_REGEX),
    candidate: z.string().max(2048),
    sdpMid: z.string().max(64).nullable().optional(),
    sdpMLineIndex: z.number().int().min(0).max(32).nullable().optional(),
  }),
  // Honest Host-Relayed Data Fallback (used when direct WebRTC cannot connect or peer count > cap)
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("relay_threat_message"),
    fromPeerId: z.string().regex(PEER_ID_REGEX),
    toPeerId: z.string().regex(PEER_ID_REGEX).optional(), // omitted = broadcast
    message: SignedThreatMessageSchema,
  }),
  // History exchange between two peers without a direct link
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("history_ids"),
    fromPeerId: z.string().regex(PEER_ID_REGEX),
    toPeerId: z.string().regex(PEER_ID_REGEX),
    ...HistoryIdsFields,
  }),
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("history_batch"),
    fromPeerId: z.string().regex(PEER_ID_REGEX),
    toPeerId: z.string().regex(PEER_ID_REGEX),
    ...HistoryBatchFields,
  }),
  // Heartbeat keep-alive
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("heartbeat"),
    peerId: z.string().regex(PEER_ID_REGEX),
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
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("history_ids"),
    ...HistoryIdsFields,
  }),
  z.object({
    v: z.literal(PROTOCOL_VERSION),
    type: z.literal("history_batch"),
    ...HistoryBatchFields,
  }),
]);
export type DirectChannelMessage = z.infer<typeof DirectChannelMessageSchema>;

/** True for messages that go from one peer to another one and that a host only passes on. */
export function isPeerToPeer(
  msg: SignalingMessage
): msg is Extract<SignalingMessage, { fromPeerId: string; toPeerId?: string }> {
  return "fromPeerId" in msg;
}

/**
 * What a joiner signs to prove its key. The channel is the certificate pin of a LAN host or the
 * room of a relay, so a host can't use the answer to join somewhere else as this peer.
 */
export function joinProof(fields: {
  nonce: string;
  sessionId: string;
  peerId: string;
  hostPeerId: string;
  channel: string;
}): Record<string, string> {
  return { type: "swarmsec-join-v2", ...fields };
}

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

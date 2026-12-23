/**
 * Shared Zod schemas & types for the centralized SwarmSec Python Registrar API.
 *
 * Mirrors `src/swarmsec/registrar/models.py` verbatim so Electron Main Process,
 * Renderer UI, and Python FastAPI Registrar share identical field contracts.
 */

import { z } from "zod";
import { sha256Hex } from "./hash";

export const RegistrarCredentialSchema = z.object({
  credential_id: z.string().min(4).max(128),
  pseudonym_public_key: z.string().min(40).max(64), // raw 32-byte Ed25519 base64
  status: z.enum(["active", "revoked"]),
  issued_at: z.string().min(10).max(64),
  expires_at: z.string().min(10).max(64),
  registrar_signatures: z.array(z.string().min(64).max(128)).min(1).max(5),
});
export type RegistrarCredential = z.infer<typeof RegistrarCredentialSchema>;

export const CredentialStatusUpdateSchema = z.object({
  credential_id: z.string().min(4).max(128),
  new_status: z.enum(["active", "revoked"]),
  updated_at: z.string().min(10).max(64),
  registrar_signatures: z.array(z.string().min(64).max(128)).min(1).max(5),
});
export type CredentialStatusUpdate = z.infer<typeof CredentialStatusUpdateSchema>;

export const KEYS_ENTRY = "swarmsec-registrar-keys";
const RegistrarKeySetSchema = z.array(z.string().min(40).max(64)).length(3);
/** The registrar's keys from this log entry on. */
export const RegistrarKeysSchema = z.object({
  type: z.literal(KEYS_ENTRY),
  keys: RegistrarKeySetSchema,
  previous_keys: RegistrarKeySetSchema.nullable(),
  changed_at: z.string().max(64),
  registrar_signatures: z.array(z.string().min(64).max(128)).min(1).max(5),
});
export type RegistrarKeys = z.infer<typeof RegistrarKeysSchema>;

export const TransparencyLogEntrySchema = z.object({
  index: z.number().int().min(0),
  payload_canonical: z.string().min(4),
  prev_hash: z.string().regex(/^[a-f0-9]{64}$/),
  entry_hash: z.string().regex(/^[a-f0-9]{64}$/),
});
export type TransparencyLogEntry = z.infer<typeof TransparencyLogEntrySchema>;

export const RegistrationResponseSchema = z.object({
  credential: RegistrarCredentialSchema,
  log_entry: TransparencyLogEntrySchema,
});
export type RegistrationResponse = z.infer<typeof RegistrationResponseSchema>;

/** SHA-256 of a registrar key, as the registrar prints it in its log. */
export function registrarFingerprint(rawKeyB64: string): string {
  return sha256Hex(Uint8Array.from(atob(rawKeyB64), (c) => c.charCodeAt(0)));
}

export const PeerRegistrarStatusSchema = z.enum([
  "verified",
  "revoked",
  "expired",
  "invalid",
  "unregistered",
  // The registrar could not be asked. The app asks again later.
  "unchecked",
]);
export type PeerRegistrarStatus = z.infer<typeof PeerRegistrarStatusSchema>;

/**
 * Whether the reports of a sender with this status take part in the ranking. A revoked sender never
 * does, and neither does one that claims a credential it does not hold.
 */
export function countsInRanking(status: PeerRegistrarStatus, credentialRequired: boolean): boolean {
  if (credentialRequired) return status === "verified";
  return status !== "revoked" && status !== "invalid";
}

export interface LocalRegistrarRecord {
  registrarUrl: string;
  credential: RegistrarCredential;
  logEntry: TransparencyLogEntry;
  registrarPubkeysRawB64: string[];
  resolvedStatus: "active" | "revoked" | "expired";
  keyMatchesLocalIdentity: boolean;
  lastCheckedAt: string;
}

export interface JoinerCredentialCheckResult {
  ok: boolean;
  status: PeerRegistrarStatus;
  errorCode?:
    | "MISSING_CREDENTIAL"
    | "INVALID_CREDENTIAL"
    | "REVOKED_CREDENTIAL"
    | "EXPIRED_CREDENTIAL";
  errorMessage?: string;
}

export type JoinerCredentialVerifier = (
  credential: RegistrarCredential | undefined,
  peerSpkiPubB64: string
) => Promise<JoinerCredentialCheckResult>;

const LOCALHOST_HOSTNAMES = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

/**
 * Normalize and validate a Registrar URL.
 * - Strictly requires `https://` for any remote host.
 * - Allows `http://` ONLY for `127.0.0.1`, `localhost`, or `::1` (local dev & tests).
 */
export function normalizeRegistrarUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new Error("Registrar server URL cannot be empty.");
  }

  const withScheme =
    /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error(`Invalid Registrar URL: "${rawUrl}".`);
  }

  if (!parsed.hostname) {
    throw new Error(`Invalid Registrar URL hostname: "${rawUrl}".`);
  }

  const isLocal = LOCALHOST_HOSTNAMES.has(parsed.hostname.toLowerCase());
  if (parsed.protocol === "http:") {
    if (!isLocal) {
      throw new Error(
        `Plaintext http:// is forbidden for remote Registrar "${parsed.hostname}"; use https://.`
      );
    }
  } else if (parsed.protocol !== "https:") {
    throw new Error(`Unsupported Registrar protocol "${parsed.protocol}"; expected https://.`);
  }

  return parsed.toString().replace(/\/$/, "");
}

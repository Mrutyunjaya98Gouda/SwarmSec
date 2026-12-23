/**
 * Cryptographic verification helpers bridging Electron Desktop (SPKI DER Ed25519)
 * and the Python FastAPI Registrar (raw 32-byte Ed25519 + 2-of-3 signatures).
 *
 * Parity targets:
 * - `src/swarmsec/crypto/keys.py` (`serialize_public_key` / `deserialize_public_key`)
 * - `src/swarmsec/registrar/credential.py` (`has_two_signatures`)
 */

import type { CredentialStatusUpdate, RegistrarCredential } from "../shared/registrar";
import { verifyCanonicalSignature } from "./keyStore";

// Fixed 12-byte ASN.1 DER prefix for Ed25519 SubjectPublicKeyInfo (RFC 8410)
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/**
 * Convert Desktop's 44-byte SPKI DER Ed25519 public key (base64) into
 * Python Registrar's raw 32-byte Ed25519 public key (base64).
 */
export function spkiDerB64ToRaw32B64(spkiB64: string): string {
  const der = Buffer.from(spkiB64.trim(), "base64");
  if (der.length !== 44 || !der.subarray(0, 12).equals(ED25519_SPKI_PREFIX)) {
    throw new Error("Expected a 44-byte Ed25519 SPKI DER public key.");
  }
  return der.subarray(12).toString("base64");
}

/**
 * Convert Python Registrar's raw 32-byte Ed25519 public key (base64) into
 * Node/Desktop's 44-byte SPKI DER Ed25519 public key (base64).
 */
export function raw32B64ToSpkiDerB64(raw32B64: string): string {
  const raw = Buffer.from(raw32B64.trim(), "base64");
  if (raw.length !== 32) {
    throw new Error(`Expected 32-byte raw Ed25519 public key (got ${raw.length} bytes).`);
  }
  return Buffer.concat([ED25519_SPKI_PREFIX, raw]).toString("base64");
}

export function credentialSignableFields(cred: RegistrarCredential): Record<string, string> {
  return {
    credential_id: cred.credential_id,
    pseudonym_public_key: cred.pseudonym_public_key,
    status: cred.status,
    issued_at: cred.issued_at,
    expires_at: cred.expires_at,
  };
}

export function statusUpdateSignableFields(update: CredentialStatusUpdate): Record<string, string> {
  return {
    credential_id: update.credential_id,
    new_status: update.new_status,
    updated_at: update.updated_at,
  };
}

/**
 * Verify 2-of-3 distinct Registrar Ed25519 signatures over an RFC 8785 canonical payload.
 * Never allows a duplicated signature from the same registrar key to count twice.
 */
export function verifyTwoOfThreeThreshold(
  signablePayload: unknown,
  signaturesB64: string[],
  registrarPubkeysRawB64: string[]
): boolean {
  if (signaturesB64.length < 2 || registrarPubkeysRawB64.length < 2) {
    return false;
  }

  let spkiKeys: string[];
  try {
    spkiKeys = registrarPubkeysRawB64.map((raw) => raw32B64ToSpkiDerB64(raw));
  } catch {
    return false;
  }

  const matchedKeyIndices = new Set<number>();
  for (const sigB64 of signaturesB64) {
    for (let idx = 0; idx < spkiKeys.length; idx++) {
      if (matchedKeyIndices.has(idx)) continue;
      if (verifyCanonicalSignature(spkiKeys[idx], signablePayload, sigB64)) {
        matchedKeyIndices.add(idx);
        break;
      }
    }
  }
  return matchedKeyIndices.size >= 2;
}

export function isCredentialExpired(
  credential: Pick<RegistrarCredential, "expires_at">,
  nowMs = Date.now()
): boolean {
  if (!credential.expires_at) return false;
  const expiresMs = Date.parse(credential.expires_at);
  if (!Number.isFinite(expiresMs)) return true;
  return nowMs > expiresMs;
}

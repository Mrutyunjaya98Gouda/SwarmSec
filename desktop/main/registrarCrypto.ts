/**
 * Cryptographic verification helpers bridging Electron Desktop (SPKI DER Ed25519)
 * and the Python FastAPI Registrar (raw 32-byte Ed25519 + 2-of-3 signatures + Merkle tree).
 *
 * Parity targets:
 * - `src/swarmsec/crypto/keys.py` (`serialize_public_key` / `deserialize_public_key`)
 * - `src/swarmsec/registrar/credential.py` (`verify_credential` / `verify_status_update`)
 * - `src/swarmsec/registrar/transparency_log.py` (`_compute_entry_hash`, `_merkle_hash`)
 */

import crypto from "node:crypto";
import { canonicalizeBytes } from "../shared/canonicalize";
import type {
  CredentialStatusUpdate,
  MerkleInclusionProof,
  RegistrarCredential,
  TransparencyLogEntry,
} from "../shared/registrar";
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
function verifyTwoOfThreeThreshold(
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

export function verifyRegistrarCredential(
  credential: RegistrarCredential,
  registrarPubkeysRawB64: string[]
): boolean {
  return verifyTwoOfThreeThreshold(
    credentialSignableFields(credential),
    credential.registrar_signatures,
    registrarPubkeysRawB64
  );
}

export function verifyRegistrarStatusUpdate(
  update: CredentialStatusUpdate,
  registrarPubkeysRawB64: string[]
): boolean {
  return verifyTwoOfThreeThreshold(
    statusUpdateSignableFields(update),
    update.registrar_signatures,
    registrarPubkeysRawB64
  );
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

export function computeLogEntryHash(prevHashHex: string, payloadCanonicalBytes: Buffer): string {
  const prevBytes = Buffer.from(prevHashHex, "hex");
  return crypto.createHash("sha256").update(prevBytes).update(payloadCanonicalBytes).digest("hex");
}

export function verifyLogEntryHash(entry: TransparencyLogEntry): boolean {
  try {
    const payloadBytes = Buffer.from(entry.payload_canonical, "base64");
    const parsed = JSON.parse(payloadBytes.toString("utf8")) as unknown;
    // Confirm payload_canonical is indeed RFC 8785 canonical JSON
    const recanonicalized = Buffer.from(canonicalizeBytes(parsed));
    if (!recanonicalized.equals(payloadBytes)) {
      return false;
    }
    const expectedHash = computeLogEntryHash(entry.prev_hash, payloadBytes);
    return expectedHash === entry.entry_hash.toLowerCase();
  } catch {
    return false;
  }
}

export function verifyMerkleInclusionProof(
  entry: TransparencyLogEntry,
  proof: MerkleInclusionProof
): boolean {
  if (!verifyLogEntryHash(entry)) return false;
  if (entry.index !== proof.index) return false;
  if (entry.entry_hash.toLowerCase() !== proof.leaf_hash.toLowerCase()) return false;

  let current = proof.leaf_hash.toLowerCase();
  for (const step of proof.audit_path) {
    const sibling = step.hash.toLowerCase();
    const h = crypto.createHash("sha256");
    if (step.direction === "left") {
      h.update(Buffer.from(sibling, "hex"));
      h.update(Buffer.from(current, "hex"));
    } else {
      h.update(Buffer.from(current, "hex"));
      h.update(Buffer.from(sibling, "hex"));
    }
    current = h.digest("hex");
  }

  return current === proof.merkle_root.toLowerCase();
}

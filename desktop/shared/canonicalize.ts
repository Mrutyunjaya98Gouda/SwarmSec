/**
 * RFC 8785 JSON Canonicalization Scheme (JCS).
 *
 * AGENTS.md hard constraint:
 *   "Canonicalize before signing, always — RFC 8785 JSON Canonicalization
 *    on the envelope before Ed25519 signing. Not optional."
 */

import canonicalizeLib from "canonicalize";

export function canonicalizeJson(value: unknown): string {
  const result = canonicalizeLib(value);
  if (typeof result !== "string") {
    throw new Error("RFC 8785 canonicalization failed: non-serializable value");
  }
  return result;
}

export function canonicalizeBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(canonicalizeJson(value));
}

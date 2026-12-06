/**
 * Pseudonymous peer identity derivation.
 *
 * Each SwarmSec installation generates an Ed25519 keypair in the Main Process.
 * The stable pseudonymous peerId is derived deterministically from the SPKI/raw
 * public key fingerprint — never from a real name, email, hostname, or IP.
 */

import { sha256Hex } from "./hash";

export type KeyStorageMode = "safeStorage" | "insecure-test-plaintext";

export interface LocalIdentitySummary {
  peerId: string;
  publicKeyB64: string;
  fingerprint: string;
  createdAt: string;
  storageMode: KeyStorageMode;
}

export interface KeystoreStatus {
  available: boolean;
  storageMode: KeyStorageMode | null;
  error?: string;
}

export function derivePeerId(publicKeyB64: string): string {
  const digest = sha256Hex(publicKeyB64.trim());
  return `peer-${digest.slice(0, 12)}`;
}

export function formatPublicKeyFingerprint(publicKeyB64: string): string {
  const hex = sha256Hex(publicKeyB64.trim()).slice(0, 32).toUpperCase();
  return hex.match(/.{1,4}/g)?.join(":") ?? hex;
}

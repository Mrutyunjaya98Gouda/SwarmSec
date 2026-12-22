/**
 * Main-Process Host-Blind End-to-End Encryption (E2EE) primitives.
 *
 * Uses Node.js built-in `node:crypto` only:
 * - X25519 ephemeral ECDH for pairwise Host <-> Joiner key agreement
 * - HKDF-SHA256 with room & sorted-peer domain separation
 * - AES-256-GCM with fresh 96-bit random IVs and RFC 8785 canonical AAD
 *
 * Keys stay strictly in the Electron Main Process and never cross IPC.
 */

import crypto from "node:crypto";
import { canonicalizeBytes } from "../shared/canonicalize";
import type { EncryptedFrameScope } from "../shared/relayProtocol";

export interface X25519KeyPair {
  privateKey: crypto.KeyObject;
  publicKeyB64: string;
}

export interface FrameAad {
  roomId: string;
  fromPeerId: string;
  toPeerId: string; // peerId or "*" for room broadcast
  scope: EncryptedFrameScope;
  keyEpoch: number;
}

export interface EncryptedCiphertext {
  ivB64: string;
  ciphertextB64: string;
  tagB64: string;
}

export function generateX25519KeyPair(): X25519KeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519");
  const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  return {
    privateKey,
    publicKeyB64: spkiDer.toString("base64"),
  };
}

export function derivePairwiseKey(
  localPrivateKey: crypto.KeyObject,
  remotePublicKeyB64: string,
  roomId: string,
  peerA: string,
  peerB: string
): Buffer {
  const remotePub = crypto.createPublicKey({
    key: Buffer.from(remotePublicKeyB64, "base64"),
    format: "der",
    type: "spki",
  });
  if (remotePub.asymmetricKeyType !== "x25519") {
    throw new Error("Remote E2EE public key must be X25519.");
  }
  const sharedSecret = crypto.diffieHellman({
    privateKey: localPrivateKey,
    publicKey: remotePub,
  });
  const orderedPeers = peerA < peerB ? `${peerA}:${peerB}` : `${peerB}:${peerA}`;
  const info = Buffer.from(`swarmsec-pairwise-v1:${orderedPeers}`, "utf8");
  const salt = Buffer.from(roomId, "utf8");
  return Buffer.from(crypto.hkdfSync("sha256", sharedSecret, salt, info, 32));
}

export function generateGroupKey(): Buffer {
  return crypto.randomBytes(32);
}

export function encryptFramePayload(
  key: Buffer,
  plaintext: unknown,
  aad: FrameAad
): EncryptedCiphertext {
  if (key.length !== 32) {
    throw new Error("AES-256-GCM key must be exactly 32 bytes.");
  }
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(canonicalizeBytes(aad)));
  const plaintextBytes = Buffer.from(JSON.stringify(plaintext), "utf8");
  const encrypted = Buffer.concat([cipher.update(plaintextBytes), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ivB64: iv.toString("base64"),
    ciphertextB64: encrypted.toString("base64"),
    tagB64: tag.toString("base64"),
  };
}

export function decryptFramePayload(
  key: Buffer,
  encrypted: EncryptedCiphertext,
  aad: FrameAad
): unknown {
  if (key.length !== 32) {
    throw new Error("AES-256-GCM key must be exactly 32 bytes.");
  }
  const iv = Buffer.from(encrypted.ivB64, "base64");
  const tag = Buffer.from(encrypted.tagB64, "base64");
  const ciphertext = Buffer.from(encrypted.ciphertextB64, "base64");
  if (iv.length !== 12 || tag.length !== 16) {
    throw new Error("Invalid AES-256-GCM IV or auth tag length.");
  }
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(Buffer.from(canonicalizeBytes(aad)));
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(decrypted.toString("utf8"));
}

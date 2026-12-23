import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { canonicalizeBytes } from "@shared/canonicalize";
import {
  IdentityKeyStore,
  KeyStoreUnavailableError,
  verifyCanonicalSignature,
  type SafeStorageAdapter,
} from "../main/keyStore";

function makeMemorySafeStorage(available = true): SafeStorageAdapter {
  const key = crypto.randomBytes(32);
  return {
    isEncryptionAvailable: () => available,
    encryptString: (plainText: string) => {
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
      const enc = Buffer.concat([cipher.update(plainText, "utf8"), cipher.final()]);
      const tag = cipher.getAuthTag();
      return Buffer.concat([iv, tag, enc]);
    },
    decryptString: (blob: Buffer) => {
      const iv = blob.subarray(0, 12);
      const tag = blob.subarray(12, 28);
      const enc = blob.subarray(28);
      const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(enc), decipher.final()]).toString("utf8");
    },
  };
}

describe("IdentityKeyStore fail-closed & encrypted storage policy", () => {
  const tempDirs: string[] = [];
  const mkDir = () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-ks-"));
    tempDirs.push(dir);
    return dir;
  };

  afterEach(() => {
    for (const d of tempDirs) fs.rmSync(d, { recursive: true, force: true });
    tempDirs.length = 0;
  });

  it("fails closed without writing plaintext keys when safeStorage is unavailable", () => {
    const dir = mkDir();
    expect(() => new IdentityKeyStore(dir)).toThrow(KeyStoreUnavailableError);
    expect(() => new IdentityKeyStore(dir, { safeStorage: makeMemorySafeStorage(false) })).toThrow(
      KeyStoreUnavailableError
    );
    expect(fs.existsSync(path.join(dir, "swarmsec-identity.json"))).toBe(false);
  });

  it("encrypts private key at rest with safeStorage and never writes plaintext DER", () => {
    const dir = mkDir();
    const safe = makeMemorySafeStorage(true);
    const ks1 = new IdentityKeyStore(dir, { safeStorage: safe });
    const summary = ks1.getSummary();
    expect(summary.storageMode).toBe("safeStorage");

    const disk = JSON.parse(fs.readFileSync(path.join(dir, "swarmsec-identity.json"), "utf8"));
    expect(disk.storageMode).toBe("safeStorage");
    expect(disk.encryptedPrivateKeyB64).toBeTruthy();
    expect(disk.privateKeyDerB64).toBeUndefined();

    // Reloading with the same safeStorage recovers the identical peerId and keypair
    const ks2 = new IdentityKeyStore(dir, { safeStorage: safe });
    expect(ks2.getSummary().peerId).toBe(summary.peerId);

    const payload = { hello: "world", n: 42 };
    const sig = ks1.signCanonical(payload);
    expect(verifyCanonicalSignature(ks2.getSummary().publicKeyB64, payload, sig)).toBe(true);
    expect(
      crypto.verify(
        null,
        Buffer.from(canonicalizeBytes(payload)),
        crypto.createPublicKey({
          key: Buffer.from(ks2.getSummary().publicKeyB64, "base64"),
          format: "der",
          type: "spki",
        }),
        Buffer.from(sig, "base64")
      )
    ).toBe(true);
  });

  it("refuses to load an unencrypted test keystore unless allowInsecurePlaintext is explicitly set", () => {
    const dir = mkDir();
    const insecureKs = new IdentityKeyStore(dir, { allowInsecurePlaintext: true });
    const summary = insecureKs.getSummary();
    expect(summary.storageMode).toBe("insecure-test-plaintext");

    // Launching again WITHOUT the explicit opt-in flag must fail closed rather than silently loading it
    expect(() => new IdentityKeyStore(dir)).toThrow(KeyStoreUnavailableError);

    // Explicitly opting in reloads the same test identity
    const reloaded = new IdentityKeyStore(dir, { allowInsecurePlaintext: true });
    expect(reloaded.getSummary().peerId).toBe(summary.peerId);
    expect(reloaded.rotate().peerId).not.toBe(summary.peerId);
  });

  it("keeps an identity file that it can't read, instead of replacing the key", () => {
    for (const content of ["{ damaged", JSON.stringify({ version: 9, publicKeyDerB64: "x" })]) {
      const dir = mkDir();
      fs.writeFileSync(path.join(dir, "swarmsec-identity.json"), content);
      new IdentityKeyStore(dir, { allowInsecurePlaintext: true });
      const kept = fs.readdirSync(dir).filter((name) => name.includes(".corrupt."));
      expect(kept.map((name) => fs.readFileSync(path.join(dir, name), "utf8"))).toEqual([content]);
    }
  });
});

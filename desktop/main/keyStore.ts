/**
 * Per-installation Ed25519 pseudonymous identity & signing keystore.
 *
 * Runs strictly in Electron's Main Process. Private key material is encrypted
 * at rest using Electron safeStorage when the OS keychain is available, or
 * stored with 0o600 permissions as an explicitly documented fallback.
 * Private keys NEVER cross IPC into the renderer process.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { canonicalizeBytes } from "../shared/canonicalize";
import {
  derivePeerId,
  formatPublicKeyFingerprint,
  type LocalIdentitySummary,
} from "../shared/identity";

export interface SafeStorageAdapter {
  isEncryptionAvailable(): boolean;
  encryptString(plainText: string): Buffer;
  decryptString(encrypted: Buffer): string;
}

interface PersistedKeyFile {
  version: 1;
  createdAt: string;
  publicKeyDerB64: string;
  storageMode: "safeStorage" | "file-0600";
  encryptedPrivateKeyB64?: string;
  privateKeyDerB64?: string;
}

export class IdentityKeyStore {
  private readonly keyFilePath: string;
  private readonly safeStorage?: SafeStorageAdapter;
  private privateKey!: crypto.KeyObject;
  private publicKeyDerB64!: string;
  private peerId!: string;
  private createdAt!: string;
  private storageMode: "safeStorage" | "file-0600" = "file-0600";

  constructor(dataDir: string, safeStorage?: SafeStorageAdapter) {
    fs.mkdirSync(dataDir, { recursive: true });
    this.keyFilePath = path.join(dataDir, "swarmsec-identity.json");
    this.safeStorage = safeStorage;
    this.loadOrGenerate();
  }

  private loadOrGenerate(): void {
    if (fs.existsSync(this.keyFilePath)) {
      try {
        const raw = fs.readFileSync(this.keyFilePath, "utf8");
        const parsed = JSON.parse(raw) as PersistedKeyFile;
        if (parsed.version === 1 && parsed.publicKeyDerB64) {
          let privDerB64: string | undefined;
          if (parsed.storageMode === "safeStorage" && parsed.encryptedPrivateKeyB64) {
            if (this.safeStorage?.isEncryptionAvailable()) {
              privDerB64 = this.safeStorage.decryptString(
                Buffer.from(parsed.encryptedPrivateKeyB64, "base64")
              );
            }
          } else if (parsed.privateKeyDerB64) {
            privDerB64 = parsed.privateKeyDerB64;
          }

          if (privDerB64) {
            this.privateKey = crypto.createPrivateKey({
              key: Buffer.from(privDerB64, "base64"),
              format: "der",
              type: "pkcs8",
            });
            // Validate SPKI public key parses cleanly
            crypto.createPublicKey({
              key: Buffer.from(parsed.publicKeyDerB64, "base64"),
              format: "der",
              type: "spki",
            });
            this.publicKeyDerB64 = parsed.publicKeyDerB64;
            this.peerId = derivePeerId(this.publicKeyDerB64);
            this.createdAt = parsed.createdAt;
            this.storageMode = parsed.storageMode;
            return;
          }
        }
      } catch {
        // Backup corrupt key file and regenerate cleanly
        const backup = `${this.keyFilePath}.corrupt.${Date.now()}`;
        try {
          fs.renameSync(this.keyFilePath, backup);
        } catch {
          // ignore
        }
      }
    }

    this.generateAndPersist();
  }

  private generateAndPersist(): void {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
    const privDer = privateKey.export({ format: "der", type: "pkcs8" });
    const pubDer = publicKey.export({ format: "der", type: "spki" });

    this.privateKey = privateKey;
    this.publicKeyDerB64 = pubDer.toString("base64");
    this.peerId = derivePeerId(this.publicKeyDerB64);
    this.createdAt = new Date().toISOString();

    const privB64 = privDer.toString("base64");
    const useSafe = Boolean(this.safeStorage?.isEncryptionAvailable());
    this.storageMode = useSafe ? "safeStorage" : "file-0600";

    const record: PersistedKeyFile = {
      version: 1,
      createdAt: this.createdAt,
      publicKeyDerB64: this.publicKeyDerB64,
      storageMode: this.storageMode,
      ...(useSafe
        ? {
            encryptedPrivateKeyB64: this.safeStorage!.encryptString(privB64).toString("base64"),
          }
        : {
            privateKeyDerB64: privB64,
          }),
    };

    const tmpPath = `${this.keyFilePath}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(record, null, 2), { mode: 0o600 });
    fs.renameSync(tmpPath, this.keyFilePath);
    try {
      fs.chmodSync(this.keyFilePath, 0o600);
    } catch {
      // Windows ignores POSIX chmod
    }
  }

  public rotate(): LocalIdentitySummary {
    this.generateAndPersist();
    return this.getSummary();
  }

  public getSummary(): LocalIdentitySummary {
    return {
      peerId: this.peerId,
      publicKeyB64: this.publicKeyDerB64,
      fingerprint: formatPublicKeyFingerprint(this.publicKeyDerB64),
      createdAt: this.createdAt,
      storageMode: this.storageMode,
    };
  }

  public signCanonical(payload: unknown): string {
    const canonical = canonicalizeBytes(payload);
    const sig = crypto.sign(null, Buffer.from(canonical), this.privateKey);
    return sig.toString("base64");
  }
}

export function verifyCanonicalSignature(
  publicKeyDerB64: string,
  payload: unknown,
  signatureB64: string
): boolean {
  try {
    const pubKey = crypto.createPublicKey({
      key: Buffer.from(publicKeyDerB64, "base64"),
      format: "der",
      type: "spki",
    });
    if (pubKey.asymmetricKeyType !== "ed25519") {
      return false;
    }
    const canonical = canonicalizeBytes(payload);
    const sigBuf = Buffer.from(signatureB64, "base64");
    if (sigBuf.length !== 64) {
      return false;
    }
    return crypto.verify(null, Buffer.from(canonical), pubKey, sigBuf);
  } catch {
    return false;
  }
}

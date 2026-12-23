/**
 * Per-installation Ed25519 pseudonymous identity & signing keystore.
 *
 * Security policy:
 * - Runs strictly in Electron's Main Process; private keys NEVER cross IPC.
 * - Default mode REQUIRES OS keychain encryption (Electron `safeStorage`).
 *   If `safeStorage` is unavailable, initialization FAILS CLOSED rather than
 *   silently writing an unencrypted private key (POSIX `0o600` permissions are
 *   OS access controls, not encryption at rest).
 * - Unencrypted test storage (`insecure-test-plaintext`) is permitted ONLY when
 *   explicitly enabled via `--insecure-test-keystore` (or test harness option)
 *   for non-sensitive LAN testing.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { canonicalizeBytes } from "../shared/canonicalize";
import {
  derivePeerId,
  formatPublicKeyFingerprint,
  type KeyStorageMode,
  type LocalIdentitySummary,
} from "../shared/identity";

export interface SafeStorageAdapter {
  isEncryptionAvailable(): boolean;
  encryptString(plainText: string): Buffer;
  decryptString(encrypted: Buffer): string;
}

export class KeyStoreUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KeyStoreUnavailableError";
  }
}

export interface IdentityKeyStoreOptions {
  safeStorage?: SafeStorageAdapter;
  allowInsecurePlaintext?: boolean;
}

interface PersistedKeyFile {
  version: 1 | 2;
  createdAt: string;
  publicKeyDerB64: string;
  storageMode: KeyStorageMode | "file-0600";
  encryptedPrivateKeyB64?: string;
  privateKeyDerB64?: string;
}

export class IdentityKeyStore {
  private readonly keyFilePath: string;
  private readonly safeStorage?: SafeStorageAdapter;
  private readonly allowInsecurePlaintext: boolean;
  private privateKey!: crypto.KeyObject;
  private publicKeyDerB64!: string;
  private peerId!: string;
  private createdAt!: string;
  private storageMode: KeyStorageMode = "safeStorage";

  constructor(dataDir: string, options: IdentityKeyStoreOptions = {}) {
    fs.mkdirSync(dataDir, { recursive: true });
    this.keyFilePath = path.join(dataDir, "swarmsec-identity.json");
    this.safeStorage = options.safeStorage;
    this.allowInsecurePlaintext = Boolean(options.allowInsecurePlaintext);
    this.loadOrGenerate();
  }

  private hasEncryptedKeychain(): boolean {
    return Boolean(this.safeStorage?.isEncryptionAvailable());
  }

  private requireKeychainOrOptIn(reason: string): void {
    if (!this.hasEncryptedKeychain() && !this.allowInsecurePlaintext) {
      throw new KeyStoreUnavailableError(
        `${reason} Unlock or enable an OS keyring (GNOME Keyring / KWallet on Linux, Keychain on macOS, DPAPI on Windows), or launch explicitly with --insecure-test-keystore (or SWARMSEC_INSECURE_TEST_KEYSTORE=1) for non-sensitive test sessions only.`
      );
    }
  }

  private loadOrGenerate(): void {
    if (fs.existsSync(this.keyFilePath)) {
      let parsed: PersistedKeyFile;
      try {
        const raw = fs.readFileSync(this.keyFilePath, "utf8");
        parsed = JSON.parse(raw) as PersistedKeyFile;
      } catch {
        // Require keychain or opt-in before regenerating over a corrupt file
        this.requireKeychainOrOptIn(
          "OS keychain encryption (Electron safeStorage) is unavailable while recovering the keystore."
        );
        this.setAsideAndRegenerate();
        return;
      }

      if (parsed && (parsed.version === 1 || parsed.version === 2) && parsed.publicKeyDerB64) {
        if (parsed.storageMode === "safeStorage" && parsed.encryptedPrivateKeyB64) {
          if (!this.hasEncryptedKeychain()) {
            throw new KeyStoreUnavailableError(
              "Existing SwarmSec key is encrypted with Electron safeStorage, which is currently unavailable or locked. Unlock your OS keychain to continue (cannot decrypt without it)."
            );
          }
          const privDerB64 = this.safeStorage!.decryptString(
            Buffer.from(parsed.encryptedPrivateKeyB64, "base64")
          );
          this.installLoadedKey(privDerB64, parsed.publicKeyDerB64, parsed.createdAt, "safeStorage");
          return;
        }

        if (parsed.privateKeyDerB64) {
          if (!this.allowInsecurePlaintext) {
            throw new KeyStoreUnavailableError(
              "An unencrypted test keystore exists on disk (`swarmsec-identity.json`), but `--insecure-test-keystore` is not enabled. Refusing to load unencrypted key material by default."
            );
          }
          this.installLoadedKey(
            parsed.privateKeyDerB64,
            parsed.publicKeyDerB64,
            parsed.createdAt,
            "insecure-test-plaintext"
          );
          return;
        }
      }

      this.requireKeychainOrOptIn("The identity file has a form that this version does not know.");
      this.setAsideAndRegenerate();
      return;
    }

    this.requireKeychainOrOptIn(
      "OS keychain encryption (Electron safeStorage) is unavailable; SwarmSec refuses to silently store unencrypted private keys."
    );
    this.generateAndPersist();
  }

  /** Keeps the old file. A rename that fails must stop the app, or the old key would be lost. */
  private setAsideAndRegenerate(): void {
    fs.renameSync(this.keyFilePath, `${this.keyFilePath}.corrupt.${Date.now()}`);
    this.generateAndPersist();
  }

  private installLoadedKey(
    privDerB64: string,
    publicKeyDerB64: string,
    createdAt: string,
    storageMode: KeyStorageMode
  ): void {
    this.privateKey = crypto.createPrivateKey({
      key: Buffer.from(privDerB64, "base64"),
      format: "der",
      type: "pkcs8",
    });
    crypto.createPublicKey({
      key: Buffer.from(publicKeyDerB64, "base64"),
      format: "der",
      type: "spki",
    });
    this.publicKeyDerB64 = publicKeyDerB64;
    this.peerId = derivePeerId(publicKeyDerB64);
    this.createdAt = createdAt;
    this.storageMode = storageMode;
  }

  private generateAndPersist(): void {
    this.requireKeychainOrOptIn(
      "OS keychain encryption (Electron safeStorage) is unavailable; cannot persist a newly generated keypair without `--insecure-test-keystore`."
    );

    const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
    const privDer = privateKey.export({ format: "der", type: "pkcs8" });
    const pubDer = publicKey.export({ format: "der", type: "spki" });

    this.privateKey = privateKey;
    this.publicKeyDerB64 = pubDer.toString("base64");
    this.peerId = derivePeerId(this.publicKeyDerB64);
    this.createdAt = new Date().toISOString();

    const privB64 = privDer.toString("base64");
    const useSafe = this.hasEncryptedKeychain();
    this.storageMode = useSafe ? "safeStorage" : "insecure-test-plaintext";

    const record: PersistedKeyFile = {
      version: 2,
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
    const keyDer = Buffer.from(publicKeyDerB64, "base64");
    // Peer IDs are a hash of this text. Node ignores stray characters in base64, so
    // without this check one key could be written in many ways and pose as many peers.
    if (keyDer.toString("base64") !== publicKeyDerB64) {
      return false;
    }
    const pubKey = crypto.createPublicKey({ key: keyDer, format: "der", type: "spki" });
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

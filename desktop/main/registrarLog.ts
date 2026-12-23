/**
 * What the registrar's log says, checked entry by entry. The same rules as in
 * src/swarmsec/registrar/verified_log.py, tested with the same file: tests/vectors/registrar_log.json
 */

import crypto from "node:crypto";
import { canonicalizeBytes } from "../shared/canonicalize";
import {
  CredentialStatusUpdateSchema,
  KEYS_ENTRY,
  registrarFingerprint,
  RegistrarCredentialSchema,
  RegistrarKeysSchema,
  type CredentialStatusUpdate,
  type PeerRegistrarStatus,
  type RegistrarCredential,
  type RegistrarKeys,
  type TransparencyLogEntry,
} from "../shared/registrar";
import {
  credentialSignableFields,
  isCredentialExpired,
  raw32B64ToSpkiDerB64,
  statusUpdateSignableFields,
  verifyTwoOfThreeThreshold,
} from "./registrarCrypto";

/** The log is not a correct continuation of what is known. */
export class LogError extends Error {}

export function fingerprintSet(keys: string[]): string {
  const prints = keys.map((key) => registrarFingerprint(key).toLowerCase());
  return prints.sort((a, b) => (a < b ? -1 : 1)).join();
}

function readPayload(entry: TransparencyLogEntry): { payload: Record<string, unknown>; bytes: Buffer } {
  const bytes = Buffer.from(entry.payload_canonical, "base64");
  const payload = JSON.parse(bytes.toString("utf8")) as Record<string, unknown>;
  // One content has one form, so nothing can hide in a second key of the same name.
  if (!Buffer.from(canonicalizeBytes(payload)).equals(bytes)) {
    throw new LogError("it is not in canonical form");
  }
  return { payload, bytes };
}

/** The keys that were valid at the start of a log, or null if no entry names any. */
export function firstKeys(entries: TransparencyLogEntry[]): string[] | null {
  for (const entry of entries) {
    const { payload } = readPayload(entry);
    if (payload.type === KEYS_ENTRY) {
      const named = RegistrarKeysSchema.parse(payload);
      return named.previous_keys ?? named.keys;
    }
  }
  return null;
}

export class VerifiedLog {
  public size = 0;
  public head = "0".repeat(64);
  public keys: string[];
  /** Every set of keys that this log has had, as sorted fingerprints. */
  public keyHistory: string[];
  public credentials = new Map<string, RegistrarCredential>();
  public revocations = new Map<string, CredentialStatusUpdate>();
  private byKey = new Map<string, string[]>();
  private namesKeys = false;

  constructor(keys: string[]) {
    this.keys = keys;
    this.keyHistory = [fingerprintSet(keys)];
  }

  public copy(): VerifiedLog {
    const copy = Object.assign(new VerifiedLog(this.keys), this);
    copy.keyHistory = [...this.keyHistory];
    copy.credentials = new Map(this.credentials);
    copy.revocations = new Map(this.revocations);
    copy.byKey = new Map(this.byKey);
    return copy;
  }

  /** Adds entries. After an error the object must not be used any more. */
  public extend(entries: TransparencyLogEntry[]): this {
    for (const entry of entries) {
      try {
        this.add(entry);
      } catch (error) {
        const reason = error instanceof LogError ? error.message : "it has a wrong structure";
        throw new LogError(`Entry ${this.size} is not valid: ${reason}`);
      }
    }
    return this;
  }

  /** A credential that somebody presents, for the owner of this raw public key. */
  public statusOf(credentialId: string | undefined, rawPublicKey: string): PeerRegistrarStatus {
    if (credentialId === undefined) {
      // Leaving out a revoked credential does not help its owner.
      const ids = this.byKey.get(rawPublicKey) ?? [];
      return ids.length > 0 && ids.every((id) => this.revocations.has(id))
        ? "revoked"
        : "unregistered";
    }
    const credential = this.credentials.get(credentialId);
    if (credential?.pseudonym_public_key !== rawPublicKey) return "invalid";
    if (this.revocations.has(credentialId)) return "revoked";
    return isCredentialExpired(credential) ? "expired" : "verified";
  }

  private add(entry: TransparencyLogEntry): void {
    if (entry.index !== this.size || entry.prev_hash !== this.head) {
      throw new LogError("it does not follow the entry before it");
    }
    const { payload, bytes } = readPayload(entry);
    const hash = crypto
      .createHash("sha256")
      .update(Buffer.from(entry.prev_hash, "hex"))
      .update(bytes)
      .digest("hex");
    if (hash !== entry.entry_hash) throw new LogError("its content does not match its hash");

    if (payload.type === KEYS_ENTRY) this.changeKeys(RegistrarKeysSchema.parse(payload));
    else if ("new_status" in payload) this.changeStatus(CredentialStatusUpdateSchema.parse(payload));
    else this.addCredential(RegistrarCredentialSchema.parse(payload));
    this.size += 1;
    this.head = entry.entry_hash;
  }

  private requireSignatures(signed: unknown, signatures: string[]): void {
    if (!verifyTwoOfThreeThreshold(signed, signatures, this.keys)) {
      throw new LogError("fewer than two registrar keys signed it");
    }
  }

  private changeKeys(change: RegistrarKeys): void {
    const { registrar_signatures: signatures, ...signed } = change;
    this.requireSignatures(signed, signatures);
    change.keys.forEach(raw32B64ToSpkiDerB64);
    if (new Set(change.keys.map(registrarFingerprint)).size !== 3) {
      throw new LogError("three different keys are needed");
    }
    if (!this.namesKeys && change.previous_keys === null) {
      if (change.keys.join() !== this.keys.join()) {
        throw new LogError("it names other keys than those that signed the log");
      }
    } else {
      if (change.previous_keys?.join() !== this.keys.join()) {
        throw new LogError("it replaces keys that were not valid");
      }
      // Two keys stay, so whoever stole one key can't bring in a second one of their own.
      if (change.keys.filter((key) => this.keys.includes(key)).length !== 2) {
        throw new LogError("it must replace exactly one key");
      }
    }
    this.namesKeys = true;
    this.keys = change.keys;
    this.keyHistory.push(fingerprintSet(change.keys));
  }

  private changeStatus(update: CredentialStatusUpdate): void {
    this.requireSignatures(statusUpdateSignableFields(update), update.registrar_signatures);
    if (!this.credentials.has(update.credential_id)) {
      throw new LogError("it is about an unknown credential");
    }
    // Revoking is final. The registrar never issues any other status.
    if (update.new_status === "revoked" && !this.revocations.has(update.credential_id)) {
      this.revocations.set(update.credential_id, update);
    }
  }

  private addCredential(credential: RegistrarCredential): void {
    this.requireSignatures(credentialSignableFields(credential), credential.registrar_signatures);
    if (this.credentials.has(credential.credential_id)) {
      throw new LogError("it issues a credential a second time");
    }
    this.credentials.set(credential.credential_id, credential);
    const key = credential.pseudonym_public_key;
    this.byKey.set(key, [...(this.byKey.get(key) ?? []), credential.credential_id]);
  }
}

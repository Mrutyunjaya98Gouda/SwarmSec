/**
 * Registers this app with a registrar and follows the registrar's log.
 *
 * The app keeps a copy of the log and answers every question about a credential from it. So the
 * registrar can't change what it has said before without being noticed, and does not have to be
 * reachable when a message arrives.
 */

import { z } from "zod";
import {
  normalizeRegistrarUrl,
  RegistrationResponseSchema,
  TransparencyLogEntrySchema,
  type LocalRegistrarRecord,
  type PeerRegistrarStatus,
  type RegistrarCredential,
  type TransparencyLogEntry,
} from "../shared/registrar";
import { createLogger } from "./logger";
import { spkiDerB64ToRaw32B64 } from "./registrarCrypto";
import { firstKeys, LogError, VerifiedLog } from "./registrarLog";

const logger = createLogger("RegistrarClient");

const REQUEST_TIMEOUT_MS = 10_000;
const PAGE_SIZE = 1000;
const MAX_ENTRIES = 200_000;
/** Anyone can send unknown credential IDs, so they must not cause a request each. */
const MAX_LOOKUPS_PER_MINUTE = 10;

/** Where the copies of the logs are kept, by the address of the registrar. */
export interface RegistrarLogStore {
  load(url: string): TransparencyLogEntry[];
  add(url: string, entries: TransparencyLogEntry[]): void;
}

const inMemoryStore = (): RegistrarLogStore => {
  const logs = new Map<string, TransparencyLogEntry[]>();
  return {
    load: (url) => logs.get(url) ?? [],
    add: (url, entries) => {
      logs.set(url, [...(logs.get(url) ?? []), ...entries]);
    },
  };
};

export class RegistrarClient {
  private readonly views = new Map<string, VerifiedLog>();
  private readonly running = new Map<string, Promise<boolean>>();
  private lookups: number[] = [];

  constructor(private readonly store: RegistrarLogStore = inMemoryStore()) {}

  /** Forgets what is in memory. The store decides what is read again. */
  public reset(): void {
    this.views.clear();
  }

  /** What is known without asking, or null if this registrar's log was never read. */
  public view(rawUrl: string): VerifiedLog | null {
    const url = normalizeRegistrarUrl(rawUrl);
    let view = this.views.get(url) ?? null;
    if (!view) {
      const stored = this.store.load(url);
      if (stored.length === 0) return null;
      view = this.build(stored);
      this.views.set(url, view);
    }
    return view;
  }

  private build(entries: TransparencyLogEntry[], pins?: string): VerifiedLog {
    let keys: string[] | null;
    try {
      keys = firstKeys(entries);
    } catch {
      throw new LogError("The registrar's log is damaged.");
    }
    if (!keys) throw new LogError("The log does not name the registrar's keys. It needs an update.");
    const view = new VerifiedLog(keys).extend(entries);
    if (pins && !view.keyHistory.includes(pins)) {
      throw new LogError("The registrar's keys do not have the expected fingerprints.");
    }
    return view;
  }

  /**
   * Reads what is new in the log and returns whether there was anything. `expectedFingerprints`
   * matter at the first contact. After that, the stored log says which keys are valid.
   *
   * Throws if the registrar can't be reached, or a LogError if its log is not a continuation of
   * the one that was read before. What is known stays as it is in both cases.
   */
  public sync(rawUrl: string, expectedFingerprints?: string[]): Promise<boolean> {
    const url = normalizeRegistrarUrl(rawUrl);
    const running = this.running.get(url);
    if (running && !expectedFingerprints) return running;
    const next = (running?.catch(() => false) ?? Promise.resolve(false))
      .then(() => this.syncNow(url, expectedFingerprints))
      .finally(() => {
        if (this.running.get(url) === next) this.running.delete(url);
      });
    this.running.set(url, next);
    return next;
  }

  private async syncNow(url: string, expectedFingerprints?: string[]): Promise<boolean> {
    const pins = expectedFingerprints
      ?.map((f) => f.toLowerCase())
      .sort((a, b) => (a < b ? -1 : 1))
      .join();
    const known = this.view(url);
    if (known && pins && !known.keyHistory.includes(pins)) {
      throw new LogError("The registrar's keys do not have the expected fingerprints.");
    }
    // The last known entry is read again. If it is missing or different, so is the past.
    let entries = await this.download(url, known ? known.size - 1 : 0);
    if (known) {
      if (entries[0]?.entry_hash !== known.head) {
        throw new LogError(
          "The registrar's log no longer contains what it contained before. Nothing new is accepted from it. If its operator can explain this, remove the registrar in Privacy & Data and register again."
        );
      }
      entries = entries.slice(1);
    }
    if (entries.length === 0) return false;
    const view = known ? known.copy().extend(entries) : this.build(entries, pins);
    this.store.add(url, entries);
    this.views.set(url, view);
    return true;
  }

  private async download(url: string, start: number): Promise<TransparencyLogEntry[]> {
    const entries: TransparencyLogEntry[] = [];
    for (;;) {
      const res = await fetch(`${url}/log?start=${start + entries.length}&limit=${PAGE_SIZE}`, {
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      if (!res.ok) throw new Error(`The registrar answered with HTTP ${res.status}.`);
      const page = z.array(TransparencyLogEntrySchema).max(PAGE_SIZE).safeParse(await res.json());
      if (!page.success) throw new LogError("The registrar's answer is not a log.");
      entries.push(...page.data);
      if (page.data.length < PAGE_SIZE) return entries;
      if (entries.length > MAX_ENTRIES) throw new LogError("The registrar's log is too long.");
    }
  }

  public async registerOrganization(params: {
    registrarUrl: string;
    orgId: string;
    enrolmentSecret?: string;
    expectedFingerprints?: string[];
    localSpkiPublicKeyB64: string;
  }): Promise<LocalRegistrarRecord> {
    const url = normalizeRegistrarUrl(params.registrarUrl);
    const orgId = params.orgId.trim();
    if (!orgId) throw new Error("Organization ID is required.");
    const publicKey = spkiDerB64ToRaw32B64(params.localSpkiPublicKeyB64);

    // Before the enrolment secret goes there.
    await this.sync(url, params.expectedFingerprints ?? []);

    const res = await fetch(`${url}/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        org_id: orgId,
        pseudonym_public_key: publicKey,
        enrolment_secret: params.enrolmentSecret?.trim() || null,
      }),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    if (!res.ok) {
      const body = (await res.json().catch(() => null)) as { detail?: string } | null;
      throw new Error(
        `Registration rejected by Registrar (${res.status}): ${body?.detail ?? "no reason given"}`
      );
    }
    const { credential, log_entry: logEntry } = RegistrationResponseSchema.parse(await res.json());

    await this.sync(url);
    const view = this.view(url);
    if (view?.statusOf(credential.credential_id, publicKey) !== "verified") {
      throw new Error("The new credential is not in the registrar's log. It is not used.");
    }
    return {
      registrarUrl: url,
      credential,
      logEntry,
      registrarPubkeysRawB64: view.keys,
      resolvedStatus: "active",
      keyMatchesLocalIdentity: true,
      lastCheckedAt: new Date().toISOString(),
    };
  }

  public async refreshLocalRecord(
    record: LocalRegistrarRecord,
    localSpkiPublicKeyB64: string
  ): Promise<LocalRegistrarRecord> {
    await this.sync(record.registrarUrl);
    const publicKey = record.credential.pseudonym_public_key;
    const view = this.view(record.registrarUrl);
    const status = view?.statusOf(record.credential.credential_id, publicKey);
    return {
      ...record,
      registrarPubkeysRawB64: view?.keys ?? record.registrarPubkeysRawB64,
      resolvedStatus:
        status === "verified" ? "active" : status === "expired" ? "expired" : "revoked",
      keyMatchesLocalIdentity: publicKey === spkiDerB64ToRaw32B64(localSpkiPublicKeyB64),
      lastCheckedAt: new Date().toISOString(),
    };
  }

  /** The status of a sender, from what is known. Does not ask the registrar. */
  public knownStatus(
    credentialId: string | undefined,
    spkiPublicKeyB64: string,
    registrarUrl: string
  ): PeerRegistrarStatus {
    let view: VerifiedLog | null = null;
    try {
      view = registrarUrl ? this.view(registrarUrl) : null;
    } catch (error) {
      logger.error("The stored copy of the registrar's log is damaged", { error: String(error) });
    }
    if (!view) return credentialId === undefined ? "unregistered" : "unchecked";
    return view.statusOf(credentialId, spkiDerB64ToRaw32B64(spkiPublicKeyB64));
  }

  /** Like `knownStatus`, but asks the registrar first if the credential is unknown. */
  public async checkCredential(
    credentialId: string,
    spkiPublicKeyB64: string,
    registrarUrl: string
  ): Promise<PeerRegistrarStatus> {
    if (registrarUrl && !this.view(registrarUrl)?.credentials.has(credentialId)) {
      const now = Date.now();
      this.lookups = this.lookups.filter((time) => now - time < 60_000);
      if (this.lookups.length >= MAX_LOOKUPS_PER_MINUTE) return "unchecked";
      this.lookups.push(now);
      try {
        await this.sync(registrarUrl);
      } catch (error) {
        logger.warn("Could not read the registrar's log", { error: String(error) });
        return "unchecked";
      }
    }
    return this.knownStatus(credentialId, spkiPublicKeyB64, registrarUrl);
  }

  /** Checks the credential that a peer presents when it joins, against the current log. */
  public async verifyPeerCredential(
    credential: RegistrarCredential,
    peerSpkiPublicKeyB64: string,
    registrarUrl: string
  ): Promise<{ status: PeerRegistrarStatus; reason?: string }> {
    if (registrarUrl) {
      try {
        await this.sync(registrarUrl);
      } catch (error) {
        logger.warn("Could not read the registrar's log", { error: String(error) });
        return {
          status: "unchecked",
          reason: "The registrar can't be reached, so the credential can't be checked.",
        };
      }
    }
    const status = this.knownStatus(credential.credential_id, peerSpkiPublicKeyB64, registrarUrl);
    const reasons: Partial<Record<PeerRegistrarStatus, string>> = {
      unchecked: "No registrar is set, so the credential can't be checked.",
      invalid: "The registrar did not issue this credential for the key of this peer.",
      revoked: "Credential has been revoked by the Registrar.",
      expired: "Credential has expired.",
    };
    return { status, reason: reasons[status] };
  }
}

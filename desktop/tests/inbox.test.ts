import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { registrarFingerprint, type TransparencyLogEntry } from "@shared/registrar";
import { TLP_GREEN_MARKING_ID } from "@shared/reports";
import { MAX_STORED_MESSAGES, MAX_STORED_PER_SENDER, SwarmSecDatabase } from "../main/database";
import { listRecords, receiveMessage } from "../main/inbox";
import { IdentityKeyStore } from "../main/keyStore";
import { createSignedMessage } from "../main/messages";
import { RegistrarClient } from "../main/registrarClient";
import { firstKeys, LogError, VerifiedLog } from "../main/registrarLog";
import { FakeRegistrar } from "./helpers/fakeRegistrar";

let dir = "";
let database: SwarmSecDatabase;
let registrar: RegistrarClient;
let sender: IdentityKeyStore;
const fake = { current: new FakeRegistrar() };
let sequence = 0;

const message = (options: { credential?: string; timestamp?: string; from?: IdentityKeyStore } = {}) => {
  const now = options.timestamp ?? new Date().toISOString();
  sequence += 1;
  return createSignedMessage(
    options.from ?? sender,
    {
      spec_version: "2.1",
      type: "indicator",
      created: now,
      modified: now,
      pattern: `[domain-name:value = 'host-${sequence}.example']`,
      pattern_type: "stix",
      valid_from: now,
      object_marking_refs: [TLP_GREEN_MARKING_ID],
      external_references: [],
    },
    { sequenceNumber: sequence, timestamp: now, registrarCredentialId: options.credential }
  );
};
const context = () => ({ database, registrar, registrarUrl: fake.current.url });
const receive = (m: ReturnType<typeof message>) => receiveMessage(m, "relayed", context());
const sync = () => registrar.sync(fake.current.url);
const statuses = () => listRecords(context()).map((r) => [r.registrarStatus, r.counts]);
const restart = async () => {
  database.close();
  database = await SwarmSecDatabase.open(dir);
  registrar = new RegistrarClient(database.registrarLogs);
};

beforeEach(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-inbox-"));
  database = await SwarmSecDatabase.open(dir);
  registrar = new RegistrarClient(database.registrarLogs);
  sender = new IdentityKeyStore(path.join(dir, "sender"), { allowInsecurePlaintext: true });
  fake.current = new FakeRegistrar();
  await fake.current.start();
  fake.current.issue("cred-1", sender.getSummary().publicKeyB64);
});

afterEach(async () => {
  database.close();
  await fake.current.stop();
  fs.rmSync(dir, { recursive: true, force: true });
});

describe("messages from other peers", () => {
  it("are stored only if they are genuine, and a forgery does not block the original", async () => {
    const real = message();
    const forged = structuredClone(real);
    forged.payload.object_marking_refs = [];
    expect(await receive(forged)).toMatchObject({ stored: false });
    expect(database.listMessages()).toHaveLength(0);
    expect(await receive(real)).toEqual({ stored: true });
    expect(await receive(real)).toEqual({ stored: true });
    expect(database.listMessages()).toHaveLength(1);
  });

  it("can't fill the store of a peer", async () => {
    for (let i = 0; i < MAX_STORED_PER_SENDER; i++) database.saveMessage(message(), "relayed");
    expect(await receive(message())).toMatchObject({ stored: false });
    const other = new IdentityKeyStore(path.join(dir, "other"), { allowInsecurePlaintext: true });
    expect(await receive(message({ from: other }))).toEqual({ stored: true });
  });

  /** Fills the store with copies of one message, each under another ID. */
  const fill = (count: number, copy: (i: number) => Partial<ReturnType<typeof message>["envelope"]>) => {
    const template = message();
    for (let i = 0; i < count; i++) {
      const envelope = { ...template.envelope, message_id: `msg-fill-${sequence++}`, ...copy(i) };
      database.saveMessage({ ...template, envelope }, "relayed");
    }
  };
  const senders = () => {
    const counts: Record<string, number> = {};
    for (const { message: m } of database.listMessages()) {
      counts[m.envelope.credential_id] = (counts[m.envelope.credential_id] ?? 0) + 1;
    }
    return counts;
  };

  it("of invented senders can't keep out members with a credential", async () => {
    await sync();
    database.updateSettings({ requireRegistrarCredential: true });
    database.saveMessage(message(), "local");
    fill(MAX_STORED_MESSAGES - 1, (i) => ({ credential_id: `peer-invented-${i}` }));
    const real = message({ credential: "cred-1" });
    expect(await receive(real)).toEqual({ stored: true });
    const kept = database.listMessages();
    expect(kept.filter((r) => r.transportMode === "local")).toHaveLength(1);
    expect(kept.some((r) => r.message.envelope.message_id === real.envelope.message_id)).toBe(true);
    expect(kept.length).toBeGreaterThan(MAX_STORED_MESSAGES - 2_000);
  });

  it("of a few loud members make room for a quiet one, but not the other way around", async () => {
    fill(MAX_STORED_MESSAGES, (i) => ({ credential_id: `peer-loud-${i % 10}` }));
    expect(await receive(message())).toEqual({ stored: true });
    const counts = senders();
    expect(counts[sender.getSummary().peerId]).toBe(1);
    expect(Object.values(counts).filter((n) => n === 1_900)).toHaveLength(10);
  });

  it("of senders without a credential remove nothing from a full store", async () => {
    await sync();
    database.updateSettings({ requireRegistrarCredential: true });
    const envelope = message({ credential: "cred-1" }).envelope;
    fill(MAX_STORED_MESSAGES, (i) => ({
      ...envelope,
      message_id: `msg-fill-${i}`,
      credential_id: `peer-${i % 10}`,
    }));
    expect(await receive(message())).toMatchObject({ stored: false }); // has no credential
    expect(database.listMessages()).toHaveLength(MAX_STORED_MESSAGES);
    expect(await receive(message({ credential: "cred-1" }))).toEqual({ stored: true });
  });

  it("of a loud sender in a full store don't block a quiet one after them", async () => {
    const loud = sender.getSummary().peerId;
    fill(MAX_STORED_MESSAGES, (i) => ({ credential_id: i % 11 ? `peer-${i % 11}` : loud }));
    expect(await receive(message())).toMatchObject({ stored: false });
    const quiet = new IdentityKeyStore(path.join(dir, "quiet"), { allowInsecurePlaintext: true });
    expect(await receive(message({ from: quiet }))).toEqual({ stored: true });
  });

  it("are refused if everybody in a full store has as few", async () => {
    fill(MAX_STORED_MESSAGES, (i) => ({ credential_id: `peer-quiet-${i}` }));
    expect(await receive(message())).toEqual({ stored: false, reason: "The store is full." });
    const start = Date.now();
    for (let i = 0; i < 50; i++) await receive(message()); // does not search each time
    expect(Date.now() - start).toBeLessThan(2_000);
    expect(database.listMessages()).toHaveLength(MAX_STORED_MESSAGES);
  });

  it("do not come back after their retention time", async () => {
    const old = new Date(Date.now() - 31 * 86_400_000).toISOString();
    expect(await receive(message({ timestamp: old }))).toMatchObject({ stored: false });
  });
});

describe("the registrar", () => {
  it("excludes everything from a revoked sender, also after a restart", async () => {
    await receive(message({ credential: "cred-1" }));
    await receive(message()); // the same sender without its credential
    expect(statuses()).toEqual([["verified", true], ["unregistered", true]]);

    fake.current.revoke("cred-1");
    expect(await sync()).toBe(true);
    expect(statuses()).toEqual([["revoked", false], ["revoked", false]]);
    await restart();
    expect(statuses()).toEqual([["revoked", false], ["revoked", false]]);
  });

  it.each(["shorter", "rewritten", "replaced"])("is not believed when its log is %s", async (how) => {
    await receive(message({ credential: "cred-1" }));
    fake.current.revoke("cred-1");
    await sync();
    await restart();

    if (how === "replaced") fake.current.startAgain();
    else fake.current.log.pop();
    if (how !== "shorter") {
      if (how === "replaced") fake.current.issue("cred-1", sender.getSummary().publicKeyB64);
      fake.current.issue("cred-2", sender.getSummary().publicKeyB64);
    }
    await expect(sync()).rejects.toThrow(/no longer contains/);
    expect(statuses()).toEqual([["revoked", false]]);
  });

  it("can't be used to exclude others with someone's revoked credential", async () => {
    const other = new IdentityKeyStore(path.join(dir, "other"), { allowInsecurePlaintext: true });
    await receive(message({ credential: "cred-1" }));
    await receive(message({ credential: "cred-1", from: other }));
    expect(statuses()).toEqual([["verified", true], ["invalid", false]]);
  });

  it.each(["stopped", "failing"])("is asked again when it was %s", async (how) => {
    if (how === "stopped") await fake.current.stop();
    else fake.current.status = 503;
    await receive(message({ credential: "cred-1" }));
    expect(statuses()).toEqual([["unchecked", true]]);
    database.updateSettings({ requireRegistrarCredential: true });
    expect(statuses()).toEqual([["unchecked", false]]);
    await expect(sync()).rejects.toThrow();
    if (how === "stopped") return;

    fake.current.status = 200;
    expect(await sync()).toBe(true);
    expect(statuses()).toEqual([["verified", true]]);

    // From now on it can be down.
    fake.current.status = 503;
    await receive(message({ credential: "cred-1" }));
    expect(statuses()).toEqual([["verified", true], ["verified", true]]);
  });

  it("is not flooded with questions about unknown credentials", async () => {
    await Promise.all(
      Array.from({ length: 40 }, (_, i) => receive(message({ credential: `unknown-${i}` })))
    );
    expect(fake.current.requests).toBeLessThanOrEqual(10);
  });

  it("can replace a key, and the app follows", async () => {
    await sync();
    const before = registrar.view(fake.current.url)?.keys;
    fake.current.changeKey(0);
    const other = new IdentityKeyStore(path.join(dir, "other"), { allowInsecurePlaintext: true });
    fake.current.issue("cred-2", other.getSummary().publicKeyB64);
    await receive(message({ credential: "cred-1" }));
    await receive(message({ credential: "cred-2", from: other }));
    expect(statuses()).toEqual([["verified", true], ["verified", true]]);
    expect(registrar.view(fake.current.url)?.keys).not.toEqual(before);
  });

  it("must have the fingerprints that the user entered", async () => {
    const register = (expectedFingerprints: string[]) =>
      registrar.registerOrganization({
        registrarUrl: fake.current.url,
        orgId: "org-a",
        enrolmentSecret: "secret",
        expectedFingerprints,
        localSpkiPublicKeyB64: sender.getSummary().publicKeyB64,
      });
    const wrong = ["a", "b", "c"].map((c) => c.repeat(64));
    await expect(register(wrong)).rejects.toThrow(/fingerprints/);
    expect(registrar.view(fake.current.url)).toBeNull();
    expect(fake.current.registrations).toBe(0); // the secret was not sent
    const right = fake.current.keys.map((k) => registrarFingerprint(FakeRegistrar.raw(k)));
    // With the right ones it asks for a credential, which this fake does not issue.
    await expect(register(right)).rejects.toThrow(/404/);
    await expect(register(wrong)).rejects.toThrow(/fingerprints/);
    expect(fake.current.registrations).toBe(1);
  });

  it("can't revoke without two signatures", async () => {
    await sync();
    fake.current.revoke("cred-1", 1);
    await expect(sync()).rejects.toThrow(/fewer than two/);
    await receive(message({ credential: "cred-1" }));
    expect(statuses()).toEqual([["verified", true]]);
  });
});

describe("the log vectors shared with Python", () => {
  const vectors = JSON.parse(
    fs.readFileSync(path.resolve("tests/vectors/registrar_log.json"), "utf8")
  ) as {
    good: TransparencyLogEntry[];
    keys: string[];
    fingerprints: string[];
    statuses: [string | null, string, string][];
    refused: Record<string, TransparencyLogEntry[]>;
  };
  const read = (entries: TransparencyLogEntry[]) =>
    new VerifiedLog(firstKeys(entries) ?? []).extend(entries);

  it("are read the same way", () => {
    const view = read(vectors.good);
    expect(view.keys).toEqual(vectors.keys);
    expect(view.keys.map(registrarFingerprint).sort()).toEqual(vectors.fingerprints);
    for (const [credential, key, status] of vectors.statuses) {
      expect([credential, view.statusOf(credential ?? undefined, key)]).toEqual([credential, status]);
    }
  });

  it.each(Object.keys(vectors.refused))("refuse %s", (name) => {
    expect(() => read(vectors.refused[name])).toThrow(LogError);
  });
});

describe("a registrar that answers wrongly", () => {
  const forget = () => {
    registrar = new RegistrarClient();
  };

  it("is not believed", async () => {
    fake.current.log = [{ nonsense: true }] as never;
    await expect(sync()).rejects.toThrow(/not a log/);
    fake.current.startAgain();
    const [first] = fake.current.log;
    fake.current.log = [];
    fake.current.issue("cred-1", sender.getSummary().publicKeyB64);
    await expect(sync()).rejects.toThrow(/does not name the registrar's keys/);
    fake.current.log = [{ ...first, payload_canonical: Buffer.from("{").toString("base64") }];
    await expect(sync()).rejects.toThrow(/damaged/);
    expect(registrar.view(fake.current.url)).toBeNull();
  });

  it("can not register us with a credential that its log does not have", async () => {
    const register = (orgId = "org-1") =>
      registrar.registerOrganization({
        registrarUrl: fake.current.url,
        orgId,
        localSpkiPublicKeyB64: sender.getSummary().publicKeyB64,
      });
    await expect(register(" ")).rejects.toThrow(/required/);
    await expect(register()).rejects.toThrow(/404.*no reason/);
    const issued = JSON.parse(Buffer.from(fake.current.log[1].payload_canonical, "base64").toString());
    fake.current.registration = { credential: { ...issued, credential_id: "cred-2" }, log_entry: fake.current.log[1] };
    await expect(register()).rejects.toThrow(/not in the registrar's log/);
    fake.current.registration = { credential: issued, log_entry: fake.current.log[1] };
    const record = await register();
    expect(record).toMatchObject({ resolvedStatus: "active", keyMatchesLocalIdentity: true });

    vi.useFakeTimers({ toFake: ["Date"], now: Date.parse("2100-01-01T00:00:00Z") });
    expect((await registrar.refreshLocalRecord(record, sender.getSummary().publicKeyB64)).resolvedStatus).toBe("expired");
    vi.useRealTimers();
    fake.current.revoke("cred-1");
    expect((await registrar.refreshLocalRecord(record, sender.getSummary().publicKeyB64)).resolvedStatus).toBe("revoked");
  });

  it("may have a log of several pages, and be gone when a peer joins", async () => {
    const { publicKeyB64 } = sender.getSummary();
    for (let i = 0; i < 1_000; i++) fake.current.issue(`many-${i}`, publicKeyB64);
    await Promise.all([sync(), sync()]);
    expect(fake.current.requests).toBe(2);
    expect(registrar.view(fake.current.url)?.size).toBe(1_002);
    const credential = { ...JSON.parse(Buffer.from(fake.current.log[1].payload_canonical, "base64").toString()) };
    const check = (url = fake.current.url) => registrar.verifyPeerCredential(credential, publicKeyB64, url);
    expect(await check()).toEqual({ status: "verified" });
    expect((await check("")).reason).toMatch(/No registrar is set/);
    fake.current.status = 503;
    expect((await check()).status).toBe("unchecked");
    expect(await registrar.checkCredential("unknown", publicKeyB64, fake.current.url)).toBe("unchecked");
    forget();
    expect(registrar.knownStatus(undefined, publicKeyB64, fake.current.url)).toBe("unregistered");
  });
});

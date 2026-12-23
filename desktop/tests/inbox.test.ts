import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { canonicalizeBytes } from "@shared/canonicalize";
import { registrarFingerprint } from "@shared/registrar";
import { TLP_GREEN_MARKING_ID } from "@shared/reports";
import { MAX_STORED_PER_SENDER, SwarmSecDatabase } from "../main/database";
import { receiveMessage, syncWithRegistrar } from "../main/inbox";
import { IdentityKeyStore } from "../main/keyStore";
import { createSignedMessage } from "../main/messages";
import { RegistrarClient } from "../main/registrarClient";
import { spkiDerB64ToRaw32B64 } from "../main/registrarCrypto";

/** A registrar whose answers and keys the test controls. */
class FakeRegistrar {
  keys = Array.from({ length: 3 }, () => crypto.generateKeyPairSync("ed25519"));
  credentials = new Map<string, Record<string, unknown>>();
  revocations: Record<string, unknown>[] = [];
  status = 200;
  url = "";
  private server = http.createServer((req, res) => {
    const id = req.url?.match(/^\/credential\/(.+)$/)?.[1];
    const body =
      req.url === "/pubkeys"
        ? { public_keys_b64: this.keys.map((k) => this.raw(k.publicKey)) }
        : req.url === "/revocations"
          ? this.revocations
          : id && this.credentials.get(id);
    res.writeHead(this.status !== 200 ? this.status : body ? 200 : 404);
    res.end(JSON.stringify(body ?? {}));
  });

  private raw(key: crypto.KeyObject): string {
    return spkiDerB64ToRaw32B64(key.export({ type: "spki", format: "der" }).toString("base64"));
  }
  sign(fields: Record<string, unknown>) {
    const signatures = this.keys
      .slice(0, 2)
      .map((k) => crypto.sign(null, canonicalizeBytes(fields), k.privateKey).toString("base64"));
    return { ...fields, registrar_signatures: signatures };
  }
  issue(id: string, publicKeyB64: string) {
    const credential = this.sign({
      credential_id: id,
      pseudonym_public_key: spkiDerB64ToRaw32B64(publicKeyB64),
      status: "active",
      issued_at: "2026-01-01T00:00:00Z",
      expires_at: "2099-01-01T00:00:00Z",
    });
    this.credentials.set(id, { ...credential, resolved_status: "active" });
  }
  revoke(id: string) {
    this.revocations.push(
      this.sign({ credential_id: id, new_status: "revoked", updated_at: "2026-02-01T00:00:00Z" })
    );
  }
  async start() {
    await new Promise<void>((resolve) => this.server.listen(0, "127.0.0.1", resolve));
    this.url = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
  }
  async stop() {
    this.server.closeAllConnections();
    await new Promise((resolve) => this.server.close(resolve));
  }
}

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
const receive = (m: ReturnType<typeof message>) =>
  receiveMessage(m, "relayed", { database, registrar, registrarUrl: fake.current.url });
const sync = () => syncWithRegistrar(database, registrar, fake.current.url);
const statuses = () => database.listMessages().map((r) => [r.registrarStatus, r.counts]);

beforeEach(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-inbox-"));
  database = await SwarmSecDatabase.open(dir);
  registrar = new RegistrarClient(database.registrarPins);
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

    // A registrar that has lost the revocation does not bring the sender back.
    fake.current.revocations = [];
    expect(await sync()).toBe(false);
    database.close();
    database = await SwarmSecDatabase.open(dir);
    expect(statuses()).toEqual([["revoked", false], ["revoked", false]]);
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
  });

  it("is refused when it shows other keys than the first time", async () => {
    await sync();
    fake.current.keys = new FakeRegistrar().keys;
    fake.current.revoke("cred-1");
    await expect(sync()).rejects.toThrow(/other keys than before/);
    registrar = new RegistrarClient(database.registrarPins);
    await receive(message({ credential: "cred-1" }));
    expect(statuses()).toEqual([["unchecked", true]]);
  });

  it("must have the fingerprints that the user entered", async () => {
    const register = (expectedFingerprints: string[]) =>
      registrar.registerOrganization({
        registrarUrl: fake.current.url,
        orgId: "org-a",
        expectedFingerprints,
        localSpkiPublicKeyB64: sender.getSummary().publicKeyB64,
      });
    await expect(register(["a", "b", "c"].map((c) => c.repeat(64)))).rejects.toThrow(/fingerprints/);
    expect(database.registrarPins.get(fake.current.url)).toBeNull();
    // With the right ones it goes on to ask for a credential, which this fake does not issue.
    const right = await registrar.fetchPubkeys(fake.current.url);
    await expect(register(right.map(registrarFingerprint))).rejects.toThrow(/404/);
  });

  it("can't revoke without two signatures", async () => {
    fake.current.revoke("cred-1");
    (fake.current.revocations[0].registrar_signatures as string[]).pop();
    await expect(sync()).rejects.toThrow(/did not sign/);
    await receive(message({ credential: "cred-1" }));
    expect(statuses()).toEqual([["verified", true]]);
  });
});

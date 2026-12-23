/** The checks that every received message must pass, attacked one by one. */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
  computePayloadHash,
  deriveMessageId,
  deriveObjectId,
  TLP_GREEN_MARKING_ID,
  type CtiPayload,
  type SignableEnvelope,
  type SignedThreatMessage,
  type StixIndicator,
} from "@shared/reports";
import { SwarmSecDatabase } from "../main/database";
import { IdentityKeyStore } from "../main/keyStore";
import { createSignedMessage, verifyMessage } from "../main/messages";

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-messages-"));
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

const org = (name: string) =>
  new IdentityKeyStore(path.join(dir, name), { allowInsecurePlaintext: true });
const alice = org("alice");
const mallory = org("mallory");

const now = new Date().toISOString();
const report = (address: string): Omit<StixIndicator, "id"> => ({
  spec_version: "2.1",
  type: "indicator",
  created: now,
  modified: now,
  pattern: `[ipv4-addr:value = '${address}']`,
  pattern_type: "stix",
  valid_from: now,
  object_marking_refs: [TLP_GREEN_MARKING_ID],
  external_references: [],
});

const send = (keys: IdentityKeyStore, address: string) =>
  createSignedMessage(keys, report(address), { sequenceNumber: 1, timestamp: now });

/** What a sender with its own software could send: anything, correctly hashed and signed. */
function forge(
  keys: IdentityKeyStore,
  original: SignedThreatMessage,
  payload: CtiPayload,
  changes: Partial<SignableEnvelope> = {}
): SignedThreatMessage {
  const content = {
    ...original.envelope,
    credential_id: keys.getSummary().peerId,
    sender_public_key_b64: keys.getSummary().publicKeyB64,
    payload_hash: computePayloadHash(payload),
    ...changes,
  };
  const envelope = { ...content, message_id: changes.message_id ?? deriveMessageId(content) };
  return { envelope, signature: keys.signCanonical(envelope), payload };
}

describe("received messages", () => {
  it("accepts what this app creates", () => {
    expect(verifyMessage(send(alice, "203.0.113.1"))).toEqual({ ok: true });
  });

  it("refuses a second report under the ID of the first", () => {
    const first = send(mallory, "203.0.113.1");
    const second = { ...report("198.51.100.7"), id: first.payload.id };
    expect(verifyMessage(forge(mallory, first, second))).toMatchObject({
      ok: false,
      reason: "ID does not belong to this content.",
    });
  });

  it("refuses the ID of somebody else's report, even for a copy of that report", () => {
    const real = send(alice, "203.0.113.1");
    expect(verifyMessage(forge(mallory, real, real.payload)).ok).toBe(false);
    expect(send(mallory, "203.0.113.1").payload.id).not.toBe(real.payload.id);
  });

  it("refuses a message ID that the sender chose", () => {
    const real = send(alice, "203.0.113.1");
    const other = send(mallory, "198.51.100.7");
    const taken = forge(mallory, other, other.payload, { message_id: real.envelope.message_id });
    expect(verifyMessage(taken).ok).toBe(false);
  });

  it("refuses the sender ID of another peer, a changed signature and a date in the future", () => {
    const real = send(alice, "203.0.113.1");
    const posing = forge(mallory, real, send(mallory, "203.0.113.1").payload, {
      credential_id: alice.getSummary().peerId,
    });
    expect(verifyMessage(posing).ok).toBe(false);

    expect(verifyMessage({ ...real, signature: mallory.signCanonical(real.envelope) }).ok).toBe(false);

    const later = new Date(Date.now() + 24 * 3600_000).toISOString();
    expect(verifyMessage(forge(alice, real, real.payload, { timestamp: later })).ok).toBe(false);
  });

  it("refuses messages of version 1, whose IDs were free to choose", () => {
    const real = send(alice, "203.0.113.1");
    const old = forge(alice, real, real.payload, { schema_version: 1 as unknown as 2 });
    expect(verifyMessage(old).ok).toBe(false);
  });

  it("counts an organization once after the update to longer sender IDs", async () => {
    const db = await SwarmSecDatabase.open(path.join(dir, "db"));
    const real = send(alice, "203.0.113.1");
    const stored: SignedThreatMessage = {
      ...real,
      envelope: {
        ...real.envelope,
        schema_version: 1 as unknown as 2,
        credential_id: real.envelope.credential_id.slice(0, 17),
        message_id: "msg-old",
      },
    };
    db.saveMessage(stored, true, "relayed");
    db.saveMessage(real, true, "relayed");
    const senders = db.listMessages().map((r) => r.message.envelope.credential_id);
    db.close();
    expect(senders).toEqual([alice.getSummary().peerId, alice.getSummary().peerId]);
  });

  it("derives the IDs in the published examples", () => {
    const examples = JSON.parse(fs.readFileSync("tests/vectors/content_ids.json", "utf8")) as {
      objects: { sender: string; object: CtiPayload }[];
      messages: { envelope: SignableEnvelope }[];
    };
    for (const { sender, object } of examples.objects) {
      expect(deriveObjectId(sender, object)).toBe(object.id);
    }
    for (const { envelope } of examples.messages) {
      expect(deriveMessageId(envelope)).toBe(envelope.message_id);
    }
  });
});

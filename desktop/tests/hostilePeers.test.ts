/** Attacks by a participant who has a valid invite, key or credential. */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import { derivePeerId } from "@shared/identity";
import { RELAY_PROTOCOL_VERSION } from "@shared/relayProtocol";
import {
  computePayloadHash,
  REPORT_SCHEMA_VERSION,
  TLP_GREEN_MARKING_ID,
  type CtiPayload,
  type SignedThreatMessage,
} from "@shared/reports";
import { computePatternCorroboration, type VerifiedThreatRecord } from "@shared/trust";
import { verifyCanonicalEd25519 } from "../../relay/src/protocol";
import { SwarmSecRelayServer } from "../../relay/src/server";
import { SwarmSecDatabase } from "../main/database";
import { IdentityKeyStore, verifyCanonicalSignature } from "../main/keyStore";
import { InternetRelayClient } from "../main/relayClient";
import { InternetRelayHost } from "../main/relayHost";
import { generateEphemeralTlsIdentity } from "../main/tlsCert";

let dir: string;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-hostile-"));
});
afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

const keyStore = (name: string) =>
  new IdentityKeyStore(path.join(dir, name), { allowInsecurePlaintext: true });

const common = {
  spec_version: "2.1" as const,
  created: "2026-06-01T00:00:00Z",
  modified: "2026-06-01T00:00:00Z",
  object_marking_refs: [TLP_GREEN_MARKING_ID],
};

const indicator = (id: string, pattern: string): CtiPayload => ({
  ...common,
  type: "indicator",
  id,
  pattern,
  pattern_type: "stix",
  valid_from: common.created,
  external_references: [],
});

function record(
  peer: string,
  payload: CtiPayload,
  receivedAt: string,
  messageId = `msg-${crypto.randomUUID()}`,
  timestamp = common.created
): VerifiedThreatRecord {
  const message: SignedThreatMessage = {
    envelope: {
      schema_version: REPORT_SCHEMA_VERSION,
      credential_id: peer,
      sender_public_key_b64: "A".repeat(44),
      sequence_number: 1,
      timestamp,
      message_id: messageId,
      payload_hash: computePayloadHash(payload),
    },
    signature: "B".repeat(88),
    payload,
  };
  return { message, signatureValid: true, receivedAt };
}

describe("hostile participants", () => {
  it("does not let one key pose as several peers", () => {
    const ks = keyStore("a");
    const key = ks.getSummary().publicKeyB64;
    const signature = ks.signCanonical({ n: 1 });
    expect(verifyCanonicalSignature(key, { n: 1 }, signature)).toBe(true);
    expect(verifyCanonicalEd25519({ n: 1 }, signature, key)).toBe(true);
    for (const variant of [`${key}!`, `${key.slice(0, 20)}\n${key.slice(20)}`, key.replace(/=+$/, "")]) {
      expect(derivePeerId(variant)).not.toBe(derivePeerId(key));
      expect(verifyCanonicalSignature(variant, { n: 1 }, signature)).toBe(false);
      expect(verifyCanonicalEd25519({ n: 1 }, signature, variant)).toBe(false);
    }
  });

  it("does not move endorsements to a later report that reuses an ID", () => {
    const real = `[file:hashes.'SHA-256' = '${"a".repeat(64)}']`;
    const other = `[file:hashes.'SHA-256' = '${"b".repeat(64)}']`;
    const id = "indicator--11111111";
    const records = [record("peer-00000000000000000000000000000000", indicator(id, real), "2026-06-01T00:00:01Z")];
    for (let n = 1; n < 7; n++) {
      records.push(
        record(
          `peer-0000000000000000000000000000000${n}`,
          { ...common, type: "opinion", id: `opinion--0000000${n}`, opinion: "agree", object_refs: [id] },
          "2026-06-01T00:00:02Z"
        )
      );
    }
    expect(computePatternCorroboration(real, records)?.independentSources).toBe(7);

    // Backdated, so only the arrival time tells which report came first.
    const early = "2026-05-01T00:00:00Z";
    const late = "2026-06-01T00:00:03Z";
    for (const stolen of [
      record("peer-00000000000900000000000000000000", indicator(id, other), late, undefined, early),
      record("peer-00000000000900000000000000000000", indicator("indicator--22222222", other), late, id, early),
    ]) {
      const all = [stolen, ...records];
      expect(computePatternCorroboration(other, all)).toBeNull();
      expect(computePatternCorroboration(real, all)?.independentSources).toBe(7);
    }
  });

  it("does not let a forged copy block the real message", async () => {
    const db = await SwarmSecDatabase.open(dir);
    const messageId = "msg-contested";
    const make = (value: string) =>
      record("peer-00000000000100000000000000000000", indicator("indicator--33333333", value), "", messageId).message;
    db.saveMessage(make("[forged]"), false, "relayed");
    db.saveMessage(make("[real]"), true, "relayed");
    db.saveMessage(make("[late]"), true, "relayed");
    db.saveMessage(make("[late forgery]"), false, "relayed");
    const stored = db.listMessages();
    db.close();
    expect(stored).toHaveLength(1);
    expect(stored[0].signatureValid).toBe(true);
    expect(stored[0].message.payload).toMatchObject({ pattern: "[real]" });
  });
});

describe("hostile use of the relay", () => {
  it("does not let someone with an old invite throw out a member", async () => {
    const tls = generateEphemeralTlsIdentity("localhost", { sanDns: ["localhost"], sanIps: ["127.0.0.1"] });
    const relay = new SwarmSecRelayServer({ tls: { key: tls.keyPem, cert: tls.certPem } });
    const { url } = await relay.start(0, "127.0.0.1");
    const left: string[] = [];
    const states: string[] = [];
    const host = new InternetRelayHost(
      keyStore("host"),
      { onSignalingMessage: (m) => m.type === "peer_left" && left.push(m.peerId) },
      { tlsCa: tls.certPem }
    );
    const memberKeys = keyStore("member");
    const member = new InternetRelayClient(
      memberKeys,
      { onSignalingMessage: () => {}, onStateChange: (s) => states.push(s) },
      { tlsCa: tls.certPem }
    );
    try {
      const info = await host.start({ relayUrl: url, inviteTtlMinutes: 30 });
      await member.connect(info.inviteCode);
      host.revokeInvite();

      const attacker = new WebSocket(url, { ca: tls.certPem });
      const closeCode = await new Promise<number>((resolve) => {
        attacker.once("open", () =>
          attacker.send(
            JSON.stringify({
              v: RELAY_PROTOCOL_VERSION,
              type: "relay_join_room",
              roomId: info.roomId,
              peerId: memberKeys.getSummary().peerId,
              peerX25519PubB64: "A".repeat(60),
            })
          )
        );
        attacker.once("close", resolve);
      });
      expect(closeCode).toBe(1013);
      expect(left).toEqual([]);
      expect(states.at(-1)).toBe("connected");
      expect(member.isConnected()).toBe(true);
    } finally {
      await member.disconnect();
      await host.stop();
      await relay.stop();
    }
  });

  it("limits connections by the header that the proxy controls", async () => {
    const relay = new SwarmSecRelayServer({
      trustProxy: true,
      clientIpHeader: "Fly-Client-IP",
      maxConnectionsPerMinutePerIp: 2,
    });
    const { url } = await relay.start(0, "127.0.0.1");
    const connect = (forged: string) =>
      new Promise<boolean>((resolve) => {
        const ws = new WebSocket(url, {
          headers: { "X-Forwarded-For": forged, "Fly-Client-IP": "192.0.2.1" },
        });
        ws.once("message", (raw) => {
          const { type } = JSON.parse(raw.toString()) as { type: string };
          ws.close();
          resolve(type === "relay_pong");
        });
        ws.once("open", () =>
          ws.send(JSON.stringify({ v: RELAY_PROTOCOL_VERSION, type: "relay_ping", timestamp: common.created }))
        );
      });
    try {
      expect(await connect("198.51.100.1")).toBe(true);
      expect(await connect("198.51.100.2")).toBe(true);
      expect(await connect("198.51.100.3")).toBe(false);
    } finally {
      await relay.stop();
    }
  });
});

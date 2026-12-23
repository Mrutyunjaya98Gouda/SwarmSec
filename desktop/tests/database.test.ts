import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { PEER_ID_REGEX } from "@shared/identity";
import {
  computePayloadHash,
  formatAsStixPattern,
  REPORT_SCHEMA_VERSION,
  TLP_CLEAR_MARKING_ID,
  TLP_GREEN_MARKING_ID,
  type SignedThreatMessage,
  type StixIndicator,
  type StixSighting,
} from "@shared/reports";
import { computeAllIndicatorTrust } from "@shared/trust";
import { SwarmSecDatabase } from "../main/database";

function sampleIndicatorMessage(id: string): SignedThreatMessage {
  const now = new Date();
  const payload: StixIndicator = {
    spec_version: "2.1",
    type: "indicator",
    id: `indicator--${id}`,
    created: now.toISOString(),
    modified: now.toISOString(),
    name: "Scanning probe",
    pattern: formatAsStixPattern("ipv4", "203.0.113.55"),
    pattern_type: "stix",
    valid_from: now.toISOString(),
    valid_until: new Date(now.getTime() + 48 * 3600_000).toISOString(),
    object_marking_refs: [TLP_CLEAR_MARKING_ID],
    external_references: [],
  };
  return {
    envelope: {
      schema_version: REPORT_SCHEMA_VERSION,
      credential_id: "peer-11112222333300000000000000000000",
      sender_public_key_b64: "A".repeat(44),
      sequence_number: 1,
      timestamp: now.toISOString(),
      message_id: `msg-${id}`,
      payload_hash: computePayloadHash(payload),
    },
    signature: "B".repeat(88),
    payload,
  };
}

function sampleSightingMessage(id: string, targetIndicatorId: string): SignedThreatMessage {
  const now = new Date();
  const payload: StixSighting = {
    spec_version: "2.1",
    type: "sighting",
    id: `sighting--${id}`,
    created: now.toISOString(),
    modified: now.toISOString(),
    sighting_of_ref: targetIndicatorId,
    count: 2,
    object_marking_refs: [TLP_GREEN_MARKING_ID],
    external_references: [],
  };
  return {
    envelope: {
      schema_version: REPORT_SCHEMA_VERSION,
      credential_id: "peer-44445555666600000000000000000000",
      sender_public_key_b64: "C".repeat(44),
      sequence_number: 1,
      timestamp: now.toISOString(),
      message_id: `msg-s-${id}`,
      payload_hash: computePayloadHash(payload),
    },
    signature: "B".repeat(88),
    payload,
  };
}

describe("SwarmSecDatabase SQLite persistence (v3 STIX 2.1 + Registrar)", () => {
  it("runs v3 migrations, persists STIX indicators/sightings, settings & registrar credentials across reopens, and wipes cleanly", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-db-"));
    try {
      const db1 = await SwarmSecDatabase.open(tmpDir);
      expect(db1.getStatus().schemaVersion).toBe(4);
      expect(db1.getSettings().internetRelayUrl).toBe("");
      expect(db1.nextSequenceNumber("peer-11112222333300000000000000000000")).toBe(1);
      expect(db1.nextSequenceNumber("peer-11112222333300000000000000000000")).toBe(2);

      const ind = sampleIndicatorMessage("00000001");
      db1.saveMessage(ind, true, "direct", "verified");
      db1.saveMessage(sampleSightingMessage("00000002", ind.payload.id), true, "relayed");
      expect(db1.getStatus().reportCount).toBe(1);
      expect(db1.getStatus().sightingCount).toBe(1);

      db1.saveRegistrarRecord({
        registrarUrl: "http://127.0.0.1:8000",
        credential: {
          credential_id: "cred-1234",
          pseudonym_public_key: "A".repeat(43) + "=",
          status: "active",
          issued_at: new Date().toISOString(),
          expires_at: new Date(Date.now() + 86400_000).toISOString(),
          registrar_signatures: ["S".repeat(88), "T".repeat(88)],
        },
        logEntry: {
          index: 0,
          payload_canonical: "e30=",
          prev_hash: "0".repeat(64),
          entry_hash: "a".repeat(64),
        },
        registrarPubkeysRawB64: ["A".repeat(44), "B".repeat(44), "C".repeat(44)],
        resolvedStatus: "active",
        merkleVerified: true,
        keyMatchesLocalIdentity: true,
        lastCheckedAt: new Date().toISOString(),
      });

      db1.updateSettings({ retentionDays: 14 });
      db1.close();

      const db2 = await SwarmSecDatabase.open(tmpDir);
      const msgs = db2.listMessages();
      expect(msgs).toHaveLength(2);
      expect(msgs[0].registrarStatus).toBe("verified");
      expect(msgs[1].registrarStatus).toBe("unregistered");
      expect(db2.getRegistrarRecord()?.credential.credential_id).toBe("cred-1234");
      expect(db2.getSettings().retentionDays).toBe(14);
      expect(db2.nextSequenceNumber("peer-11112222333300000000000000000000")).toBe(3);

      const wiped = db2.wipeAllData();
      expect(db2.getRegistrarRecord()).toBeNull();
      expect(wiped.reportCount).toBe(0);
      expect(wiped.sightingCount).toBe(0);
      expect(db2.listMessages()).toHaveLength(0);
      db2.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("does not touch the file of a newer version", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-newer-"));
    try {
      const db = await SwarmSecDatabase.open(tmpDir);
      const inner = db as unknown as { db: { run(sql: string): void } };
      inner.db.run("INSERT INTO schema_migrations VALUES (999, '2030-01-01');");
      db.close();
      const file = path.join(tmpDir, "swarmsec.sqlite");
      const before = fs.readFileSync(file);
      await expect(SwarmSecDatabase.open(tmpDir)).rejects.toThrow(/newer version/);
      expect(fs.readFileSync(file)).toEqual(before);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("recovers safely when the local SQLite file is corrupted", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-corrupt-"));
    try {
      fs.writeFileSync(path.join(tmpDir, "swarmsec.sqlite"), "NOT A VALID SQLITE FILE");
      const db = await SwarmSecDatabase.open(tmpDir);
      expect(db.getStatus().recoveredFromCorruption).toBe(true);
      expect(db.getStatus().schemaVersion).toBe(4);
      db.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  // The files were written by the code of those versions, see tests/fixtures/upgrade/README.md.
  it.each(["desktop-0.2.0", "desktop-0.3.0"])("keeps the data of %s", async (version) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-upgrade-"));
    // Not beyond the retention time, however long after 2026 this test runs.
    vi.useFakeTimers({ now: new Date("2026-12-24T00:00:00Z"), toFake: ["Date"] });
    try {
      fs.copyFileSync(
        path.join("tests", "fixtures", "upgrade", `${version}.sqlite`),
        path.join(tmpDir, "swarmsec.sqlite")
      );
      const db = await SwarmSecDatabase.open(tmpDir);
      expect(db.getStatus()).toMatchObject({
        schemaVersion: 4,
        reportCount: 2,
        opinionCount: 1,
        recoveredFromCorruption: false,
      });
      // The user's own setting stays. The relay that the app chose for the user goes.
      expect(db.getSettings()).toMatchObject({
        retentionDays: 90,
        internetRelayUrl: "",
        defaultTransport: "lan",
        enableStun: false,
      });
      const [summary] = computeAllIndicatorTrust(db.listMessages());
      expect(summary.reporters).toHaveLength(2);
      for (const reporter of summary.reporters) expect(reporter).toMatch(PEER_ID_REGEX);
      db.updateSettings({ internetRelayUrl: "wss://swarmsec.onrender.com" });
      db.close();

      // Whoever really wants that relay can still choose it.
      const again = await SwarmSecDatabase.open(tmpDir);
      expect(again.getSettings().internetRelayUrl).toBe("wss://swarmsec.onrender.com");
      expect(again.getStatus().reportCount).toBe(2);
      again.close();

      // The way back: the old file is still there, and an app that is too old says so.
      expect(fs.readFileSync(path.join(tmpDir, "swarmsec.sqlite.v3.bak"))).toEqual(
        fs.readFileSync(path.join("tests", "fixtures", "upgrade", `${version}.sqlite`))
      );
    } finally {
      vi.useRealTimers();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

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
import { MAX_STORED_MESSAGES, SwarmSecDatabase } from "../main/database";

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
      expect(db1.getStatus().schemaVersion).toBe(5);
      expect(db1.getSettings().internetRelayUrl).toBe("");
      expect(db1.nextSequenceNumber("peer-11112222333300000000000000000000")).toBe(1);
      expect(db1.nextSequenceNumber("peer-11112222333300000000000000000000")).toBe(2);

      const ind = sampleIndicatorMessage("00000001");
      db1.saveMessage(ind, "direct");
      db1.saveMessage(sampleSightingMessage("00000002", ind.payload.id), "relayed");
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
        keyMatchesLocalIdentity: true,
        lastCheckedAt: new Date().toISOString(),
      });

      db1.updateSettings({ retentionDays: 14 });
      db1.close();

      const db2 = await SwarmSecDatabase.open(tmpDir);
      const msgs = db2.listMessages();
      expect(msgs).toHaveLength(2);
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
      expect(db.getStatus().schemaVersion).toBe(5);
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
        schemaVersion: 5,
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
      const [summary] = computeAllIndicatorTrust(
        db.listMessages().map((m) => ({ ...m, counts: true }))
      );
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

  it("keeps every saved message when the disk is full, and saves the later ones when it has room", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-full-"));
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const db = await SwarmSecDatabase.open(tmpDir);
      db.saveMessage(sampleIndicatorMessage("00000001"), "local");
      const file = path.join(tmpDir, "swarmsec.sqlite");
      const before = fs.readFileSync(file);
      const full = vi.spyOn(fs, "writeFileSync").mockImplementation((target) => {
        fs.writeSync(target as number, "half of the ");
        throw new Error("ENOSPC: no space left on device");
      });
      expect(() => db.saveMessage(sampleIndicatorMessage("00000002"), "local")).toThrow(/ENOSPC/);
      db.saveMessage(sampleIndicatorMessage("00000003"), "relayed");
      vi.advanceTimersByTime(600);
      expect(full).toHaveBeenCalledTimes(2);
      expect(fs.readFileSync(file)).toEqual(before);
      full.mockRestore();
      vi.advanceTimersByTime(600); // it tries again by itself
      const again = await SwarmSecDatabase.open(tmpDir);
      expect(again.getStatus()).toMatchObject({ reportCount: 3, recoveredFromCorruption: false });
    } finally {
      vi.restoreAllMocks();
      vi.useRealTimers();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("moves a file with a damaged page away, and forgets what is older than the user wants", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-damaged-"));
    try {
      const db = await SwarmSecDatabase.open(tmpDir);
      for (let i = 0; i < 40; i++) db.saveMessage(sampleIndicatorMessage(`${10_000_000 + i}`), "direct");
      db.updateSettings({
        iceServers: [{ urls: "stun:stun.example:3478" }],
        thresholds: { mediumCorroboration: 1, highCorroboration: 5 },
      });
      expect(db.getSettings()).toMatchObject({
        iceServers: [{ urls: "stun:stun.example:3478" }],
        thresholds: { highCorroboration: 5 },
      });
      const inTwoYears = Date.now() + 730 * 86_400_000;
      expect(db.pruneExpired(Date.now())).toBe(0);
      db.close();
      const file = path.join(tmpDir, "swarmsec.sqlite");
      const bytes = fs.readFileSync(file);
      const pages = bytes.length / 4096;
      for (let page = 2; page < pages; page++) bytes.fill(0xff, page * 4096, page * 4096 + 16);
      const copy = path.join(tmpDir, "good");
      fs.copyFileSync(file, copy);
      fs.writeFileSync(file, bytes);
      const damaged = await SwarmSecDatabase.open(tmpDir);
      expect(damaged.getStatus()).toMatchObject({ reportCount: 0, recoveredFromCorruption: true });
      damaged.close();
      const kept = fs.readdirSync(tmpDir).find((name) => name.includes(".corrupt."));
      expect(fs.readFileSync(path.join(tmpDir, kept!))).toEqual(bytes);

      fs.copyFileSync(copy, file);
      const good = await SwarmSecDatabase.open(tmpDir);
      expect(good.pruneExpired(inTwoYears)).toBe(40);
      expect(good.getStatus().reportCount).toBe(0);
      good.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("refuses what is too old, and more than it can hold, but keeps our own", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-limits-"));
    try {
      const db = await SwarmSecDatabase.open(tmpDir);
      const later = (days: number) => Date.now() + days * 86_400_000;
      const message = sampleIndicatorMessage("00000001");
      const from = (credential: string, id: string): SignedThreatMessage => {
        const m = sampleIndicatorMessage(id);
        return { ...m, envelope: { ...m.envelope, credential_id: credential } };
      };
      expect(db.refusal(message)).toBeNull();
      expect(db.refusal(message, later(800))).toMatch(/older/);
      const expired = { ...message, payload: { ...message.payload, valid_until: "2020-01-01T00:00:00Z" } };
      expect(db.refusal(expired as SignedThreatMessage)).toMatch(/expired/);
      for (let i = 0; i < MAX_STORED_MESSAGES; i++) {
        db.saveMessage(from(`peer-${i % 10}`, `${10_000_000 + i}`), "relayed");
        if (i === MAX_STORED_MESSAGES - 2) expect(db.refusal(from("peer-0", "1"))).toMatch(/sender/);
      }
      expect(db.refusal(from("new", "1"))).toBeNull();
      expect(db.isFull()).toBe(true); // what happens then: inbox.test.ts
      db.saveMessage(message, "local");
      expect(db.getStatus().reportCount).toBe(MAX_STORED_MESSAGES + 1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

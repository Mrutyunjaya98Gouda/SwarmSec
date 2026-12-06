import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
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
      credential_id: "peer-111122223333",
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
      credential_id: "peer-444455556666",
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

describe("SwarmSecDatabase SQLite persistence (v2 STIX 2.1)", () => {
  it("runs v2 migrations, persists STIX indicators/sightings & settings across reopens, and wipes cleanly", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-db-"));
    try {
      const db1 = await SwarmSecDatabase.open(tmpDir);
      expect(db1.getStatus().schemaVersion).toBe(2);
      expect(db1.nextSequenceNumber("peer-111122223333")).toBe(1);
      expect(db1.nextSequenceNumber("peer-111122223333")).toBe(2);

      const ind = sampleIndicatorMessage("00000001");
      db1.saveMessage(ind, true, "direct");
      db1.saveMessage(sampleSightingMessage("00000002", ind.payload.id), true, "relayed");
      expect(db1.getStatus().reportCount).toBe(1);
      expect(db1.getStatus().sightingCount).toBe(1);

      db1.updateSettings({ retentionDays: 14 });
      db1.close();

      const db2 = await SwarmSecDatabase.open(tmpDir);
      expect(db2.listMessages()).toHaveLength(2);
      expect(db2.getSettings().retentionDays).toBe(14);
      expect(db2.nextSequenceNumber("peer-111122223333")).toBe(3);

      const wiped = db2.wipeAllData();
      expect(wiped.reportCount).toBe(0);
      expect(wiped.sightingCount).toBe(0);
      expect(db2.listMessages()).toHaveLength(0);
      db2.close();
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
      expect(db.getStatus().schemaVersion).toBe(2);
      db.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

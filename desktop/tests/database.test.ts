import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  computePayloadHash,
  formatAsStixPattern,
  REPORT_SCHEMA_VERSION,
  type SignedThreatMessage,
  type ThreatReportPayload,
} from "@shared/reports";
import { SwarmSecDatabase } from "../main/database";

function sampleSignedMessage(id: string): SignedThreatMessage {
  const now = new Date();
  const payload: ThreatReportPayload = {
    kind: "indicator",
    schemaVersion: REPORT_SCHEMA_VERSION,
    reportId: `report-${id}`,
    indicatorType: "ipv4",
    indicatorValue: "203.0.113.55",
    stixPattern: formatAsStixPattern("ipv4", "203.0.113.55"),
    category: "scanning",
    severity: "medium",
    tlp: "CLEAR",
    timestamp: now.toISOString(),
    expiresAt: new Date(now.getTime() + 48 * 3600_000).toISOString(),
  };
  return {
    envelope: {
      schemaVersion: REPORT_SCHEMA_VERSION,
      messageId: `msg-${id}`,
      senderPeerId: "peer-111122223333",
      senderPublicKeyB64: "A".repeat(44),
      sequenceNumber: 1,
      timestamp: now.toISOString(),
      payloadHash: computePayloadHash(payload),
    },
    signature: "B".repeat(88),
    payload,
  };
}

describe("SwarmSecDatabase SQLite persistence", () => {
  it("runs migrations, persists messages & settings across reopens, and wipes cleanly", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-db-"));
    try {
      const db1 = await SwarmSecDatabase.open(tmpDir);
      expect(db1.getStatus().schemaVersion).toBe(1);
      expect(db1.nextSequenceNumber("peer-111122223333")).toBe(1);
      expect(db1.nextSequenceNumber("peer-111122223333")).toBe(2);

      db1.saveMessage(sampleSignedMessage("00000001"), true, "direct");
      db1.updateSettings({ retentionDays: 14 });
      db1.close();

      const db2 = await SwarmSecDatabase.open(tmpDir);
      expect(db2.listMessages()).toHaveLength(1);
      expect(db2.getSettings().retentionDays).toBe(14);
      expect(db2.nextSequenceNumber("peer-111122223333")).toBe(3);

      const wiped = db2.wipeAllData();
      expect(wiped.reportCount).toBe(0);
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
      expect(db.getStatus().schemaVersion).toBe(1);
      db.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

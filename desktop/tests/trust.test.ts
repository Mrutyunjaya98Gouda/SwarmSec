import { describe, expect, it } from "vitest";
import {
  computePayloadHash,
  formatAsStixPattern,
  indicatorKey,
  REPORT_SCHEMA_VERSION,
  type IndicatorType,
  type SignedThreatMessage,
  type ThreatOpinionPayload,
  type ThreatReportPayload,
} from "@shared/reports";
import { computeIndicatorTrust, type VerifiedThreatRecord } from "@shared/trust";

function makeReport(opts: {
  peerId: string;
  type: IndicatorType;
  value: string;
  reportId: string;
  offsetMin?: number;
  expired?: boolean;
  externalRef?: string;
  signatureValid?: boolean;
}): VerifiedThreatRecord {
  const base = Date.now() + (opts.offsetMin ?? 0) * 60_000;
  const payload: ThreatReportPayload = {
    kind: "indicator",
    schemaVersion: REPORT_SCHEMA_VERSION,
    reportId: opts.reportId,
    indicatorType: opts.type,
    indicatorValue: opts.value,
    stixPattern: formatAsStixPattern(opts.type, opts.value),
    category: "c2",
    severity: "high",
    tlp: "GREEN",
    timestamp: new Date(base).toISOString(),
    expiresAt: new Date(opts.expired ? base - 60_000 : base + 72 * 3600_000).toISOString(),
    ...(opts.externalRef ? { externalRef: opts.externalRef } : {}),
  };
  const message: SignedThreatMessage = {
    envelope: {
      schemaVersion: REPORT_SCHEMA_VERSION,
      messageId: `msg-${opts.reportId}`,
      senderPeerId: opts.peerId,
      senderPublicKeyB64: "A".repeat(44),
      sequenceNumber: 1,
      timestamp: payload.timestamp,
      payloadHash: computePayloadHash(payload),
    },
    signature: "B".repeat(88),
    payload,
  };
  return { message, signatureValid: opts.signatureValid ?? true };
}

function makeOpinion(opts: {
  peerId: string;
  targetReportId: string;
  targetKey: string;
  opinionId: string;
  offsetMin?: number;
}): VerifiedThreatRecord {
  const ts = new Date(Date.now() + (opts.offsetMin ?? 1) * 60_000).toISOString();
  const payload: ThreatOpinionPayload = {
    kind: "opinion",
    schemaVersion: REPORT_SCHEMA_VERSION,
    opinionId: opts.opinionId,
    targetReportId: opts.targetReportId,
    targetIndicatorKey: opts.targetKey,
    verdict: "agree",
    tlp: "GREEN",
    timestamp: ts,
  };
  const message: SignedThreatMessage = {
    envelope: {
      schemaVersion: REPORT_SCHEMA_VERSION,
      messageId: `msg-${opts.opinionId}`,
      senderPeerId: opts.peerId,
      senderPublicKeyB64: "A".repeat(44),
      sequenceNumber: 2,
      timestamp: ts,
      payloadHash: computePayloadHash(payload),
    },
    signature: "B".repeat(88),
    payload,
  };
  return { message, signatureValid: true };
}

describe("Deterministic local corroboration scoring", () => {
  it("marks single-source reports as UNCONFIRMED with score 0.0", () => {
    const r1 = makeReport({
      peerId: "peer-000000000001",
      type: "ipv4",
      value: "203.0.113.10",
      reportId: "rep-00000001",
    });
    const res = computeIndicatorTrust(indicatorKey("ipv4", "203.0.113.10"), [r1]);
    expect(res).not.toBeNull();
    expect(res!.localCorroborationScore).toBe(0);
    expect(res!.rankingTier).toBe("UNCONFIRMED");
    expect(res!.independentSources).toBe(1);
  });

  it("deduplicates repeated reports from the same peer and ignores invalid signatures", () => {
    const hash = "a".repeat(64);
    const records = [
      makeReport({ peerId: "peer-000000000001", type: "sha256", value: hash, reportId: "rep-00000001" }),
      makeReport({ peerId: "peer-000000000001", type: "sha256", value: hash, reportId: "rep-00000002" }),
      makeReport({
        peerId: "peer-000000000002",
        type: "sha256",
        value: hash,
        reportId: "rep-00000003",
        signatureValid: false,
      }),
    ];
    const res = computeIndicatorTrust(indicatorKey("sha256", hash), records);
    expect(res!.independentSources).toBe(1);
    expect(res!.localCorroborationScore).toBe(0);
  });

  it("flags feed_overlap when two peers cite the same external reference domain", () => {
    const r1 = makeReport({
      peerId: "peer-000000000001",
      type: "domain",
      value: "bad.example",
      reportId: "rep-00000001",
      externalRef: "https://publicfeed.example/list/1",
    });
    const r2 = makeReport({
      peerId: "peer-000000000002",
      type: "domain",
      value: "bad.example",
      reportId: "rep-00000002",
      externalRef: "https://publicfeed.example/list/2",
    });
    const res = computeIndicatorTrust(indicatorKey("domain", "bad.example"), [r1, r2]);
    expect(res!.flags).toContain("feed_overlap");
    expect(res!.independentSources).toBe(1);
    expect(res!.localCorroborationScore).toBe(0);
  });

  it("advances to HIGH_CORROBORATION with 3 independent SHA-256 reports", () => {
    const hash = "b".repeat(64);
    const records = [
      makeReport({ peerId: "peer-000000000001", type: "sha256", value: hash, reportId: "rep-00000001" }),
      makeReport({ peerId: "peer-000000000002", type: "sha256", value: hash, reportId: "rep-00000002" }),
      makeReport({ peerId: "peer-000000000003", type: "sha256", value: hash, reportId: "rep-00000003" }),
    ];
    const res = computeIndicatorTrust(indicatorKey("sha256", hash), records);
    expect(res!.localCorroborationScore).toBe(2.0);
    expect(res!.rankingTier).toBe("HIGH_CORROBORATION");
    expect(res!.independentSources).toBe(3);
  });

  it("triggers correlated-evidence down-weighting on a dense mutually-endorsing cluster", () => {
    const colluders = [
      "peer-cccc00000001",
      "peer-cccc00000002",
      "peer-cccc00000003",
      "peer-cccc00000004",
    ];
    const records: VerifiedThreatRecord[] = [];
    const repIds: string[] = [];

    colluders.forEach((peerId, idx) => {
      const ip = `198.51.100.${10 + idx}`;
      const repId = `rep-col-000${idx}`;
      repIds.push(repId);
      records.push(makeReport({ peerId, type: "ipv4", value: ip, reportId: repId }));
    });

    // Dense mutual endorsement clique
    let opCounter = 0;
    for (let i = 0; i < colluders.length; i++) {
      for (let j = 0; j < colluders.length; j++) {
        if (i === j) continue;
        records.push(
          makeOpinion({
            peerId: colluders[i],
            targetReportId: repIds[j],
            targetKey: indicatorKey("ipv4", `198.51.100.${10 + j}`),
            opinionId: `op-col-${opCounter++}`,
            offsetMin: 2 + opCounter,
          })
        );
      }
    }

    const res = computeIndicatorTrust(indicatorKey("ipv4", "198.51.100.10"), records);
    expect(res!.downweighted).toBe(true);
    expect(res!.flags).toContain("feedback_downweighted");
    expect(res!.localCorroborationScore).toBe(0);
  });
});

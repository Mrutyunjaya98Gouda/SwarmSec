import { describe, expect, it } from "vitest";
import {
  computePayloadHash,
  formatAsStixPattern,
  REPORT_SCHEMA_VERSION,
  TLP_GREEN_MARKING_ID,
  type IndicatorType,
  type SignedThreatMessage,
  type StixIndicator,
  type StixOpinion,
  type StixSighting,
} from "@shared/reports";
import { computePatternCorroboration, type VerifiedThreatRecord } from "@shared/trust";

function makeIndicator(opts: {
  credId: string;
  type: IndicatorType;
  value: string;
  id: string;
  offsetMin?: number;
  expired?: boolean;
  externalRef?: string;
  signatureValid?: boolean;
}): VerifiedThreatRecord {
  const base = Date.now() + (opts.offsetMin ?? 0) * 60_000;
  const ts = new Date(base).toISOString();
  const payload: StixIndicator = {
    spec_version: "2.1",
    type: "indicator",
    id: opts.id,
    created: ts,
    modified: ts,
    pattern: formatAsStixPattern(opts.type, opts.value),
    pattern_type: "stix",
    valid_from: ts,
    valid_until: new Date(opts.expired ? base - 60_000 : base + 72 * 3600_000).toISOString(),
    object_marking_refs: [TLP_GREEN_MARKING_ID],
    external_references: opts.externalRef
      ? [{ source_name: "feed", url: opts.externalRef }]
      : [],
  };
  const message: SignedThreatMessage = {
    envelope: {
      schema_version: REPORT_SCHEMA_VERSION,
      credential_id: opts.credId,
      sender_public_key_b64: "A".repeat(44),
      sequence_number: 1,
      timestamp: ts,
      message_id: `msg-${opts.id}`,
      payload_hash: computePayloadHash(payload),
    },
    signature: "B".repeat(88),
    payload,
  };
  return { message, signatureValid: opts.signatureValid ?? true };
}

function makeSighting(opts: {
  credId: string;
  sightingOfRef: string;
  id: string;
  offsetMin?: number;
}): VerifiedThreatRecord {
  const ts = new Date(Date.now() + (opts.offsetMin ?? 2) * 60_000).toISOString();
  const payload: StixSighting = {
    spec_version: "2.1",
    type: "sighting",
    id: opts.id,
    created: ts,
    modified: ts,
    sighting_of_ref: opts.sightingOfRef,
    count: 1,
    object_marking_refs: [TLP_GREEN_MARKING_ID],
    external_references: [{ source_name: "local-sensor", url: `https://${opts.credId}.example/s` }],
  };
  const message: SignedThreatMessage = {
    envelope: {
      schema_version: REPORT_SCHEMA_VERSION,
      credential_id: opts.credId,
      sender_public_key_b64: "A".repeat(44),
      sequence_number: 2,
      timestamp: ts,
      message_id: `msg-${opts.id}`,
      payload_hash: computePayloadHash(payload),
    },
    signature: "B".repeat(88),
    payload,
  };
  return { message, signatureValid: true };
}

function makeOpinion(opts: {
  credId: string;
  targetId: string;
  id: string;
  offsetMin?: number;
}): VerifiedThreatRecord {
  const ts = new Date(Date.now() + (opts.offsetMin ?? 1) * 60_000).toISOString();
  const payload: StixOpinion = {
    spec_version: "2.1",
    type: "opinion",
    id: opts.id,
    created: ts,
    modified: ts,
    opinion: "agree",
    object_refs: [opts.targetId],
    object_marking_refs: [TLP_GREEN_MARKING_ID],
  };
  const message: SignedThreatMessage = {
    envelope: {
      schema_version: REPORT_SCHEMA_VERSION,
      credential_id: opts.credId,
      sender_public_key_b64: "A".repeat(44),
      sequence_number: 2,
      timestamp: ts,
      message_id: `msg-${opts.id}`,
      payload_hash: computePayloadHash(payload),
    },
    signature: "B".repeat(88),
    payload,
  };
  return { message, signatureValid: true };
}

describe("Deterministic local corroboration scoring (STIX 2.1)", () => {
  it("marks single-source reports as UNCONFIRMED and ignores expired indicators", () => {
    const r1 = makeIndicator({
      credId: "peer-00000000000100000000000000000000",
      type: "ipv4",
      value: "203.0.113.10",
      id: "indicator--00000001",
    });
    const res = computePatternCorroboration(formatAsStixPattern("ipv4", "203.0.113.10"), [r1]);
    expect(res).not.toBeNull();
    expect(res!.localCorroborationScore).toBe(0);
    expect(res!.rankingTier).toBe("UNCONFIRMED");
    expect(res!.independentSources).toBe(1);

    const expired = makeIndicator({
      credId: "peer-00000000000100000000000000000000",
      type: "ipv4",
      value: "203.0.113.99",
      id: "indicator--00000099",
      expired: true,
    });
    const expRes = computePatternCorroboration(formatAsStixPattern("ipv4", "203.0.113.99"), [
      expired,
    ]);
    expect(expRes!.rankingTier).toBe("EXPIRED");
    expect(expRes!.flags).toContain("expired");
  });

  it("counts independent STIX Sightings toward corroboration and deduplicates same-peer repeats", () => {
    const hash = "a".repeat(64);
    const ind1 = makeIndicator({
      credId: "peer-00000000000100000000000000000000",
      type: "sha256",
      value: hash,
      id: "indicator--00000001",
      externalRef: "https://org1.example/a",
    });
    const ind1Dup = makeIndicator({
      credId: "peer-00000000000100000000000000000000",
      type: "sha256",
      value: hash,
      id: "indicator--00000002",
    });
    const badSig = makeIndicator({
      credId: "peer-00000000000200000000000000000000",
      type: "sha256",
      value: hash,
      id: "indicator--00000003",
      signatureValid: false,
    });
    const s2 = makeSighting({
      credId: "peer-00000000000300000000000000000000",
      sightingOfRef: "indicator--00000001",
      id: "sighting--00000003",
    });

    const res = computePatternCorroboration(formatAsStixPattern("sha256", hash), [
      ind1,
      ind1Dup,
      badSig,
      s2,
    ]);
    expect(res!.independentSources).toBe(2);
    expect(res!.sightingCount).toBe(1);
    expect(res!.localCorroborationScore).toBe(1.0);
    expect(res!.rankingTier).toBe("MEDIUM_CORROBORATION");
  });

  it("triggers correlated-evidence down-weighting on a dense mutually-endorsing cluster", () => {
    const colluders = [
      "peer-cccc0000000100000000000000000000",
      "peer-cccc0000000200000000000000000000",
      "peer-cccc0000000300000000000000000000",
      "peer-cccc0000000400000000000000000000",
    ];
    const records: VerifiedThreatRecord[] = [];
    const indIds: string[] = [];

    colluders.forEach((credId, idx) => {
      const ip = `198.51.100.${10 + idx}`;
      const indId = `indicator--col-000${idx}`;
      indIds.push(indId);
      records.push(
        makeIndicator({
          credId,
          type: "ipv4",
          value: ip,
          id: indId,
          externalRef: `https://c${idx}.example/rep`,
        })
      );
    });

    let opCounter = 0;
    for (let i = 0; i < colluders.length; i++) {
      for (let j = 0; j < colluders.length; j++) {
        if (i === j) continue;
        records.push(
          makeOpinion({
            credId: colluders[i],
            targetId: indIds[j],
            id: `opinion--col-${opCounter++}`,
            offsetMin: 2 + opCounter * 120,
          })
        );
      }
    }

    const res = computePatternCorroboration(formatAsStixPattern("ipv4", "198.51.100.10"), records);
    expect(res!.downweighted).toBe(true);
    expect(res!.flags).toContain("feedback_downweighted");
    expect(res!.localCorroborationScore).toBe(0);
  });
});

import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  computePayloadHash,
  REPORT_SCHEMA_VERSION,
  TLP_CLEAR_MARKING_ID,
  TLP_GREEN_MARKING_ID,
  type SignedThreatMessage,
  type StixIndicator,
  type StixOpinion,
} from "@shared/reports";
import {
  computePatternCorroboration,
  getPatternEntropyWeight,
  type VerifiedThreatRecord,
} from "@shared/trust";

interface RawVectorMessage {
  kind: "indicator" | "opinion";
  credential_id: string;
  message_id: string;
  timestamp: string;
  first_seen?: string;
  payload: Record<string, unknown>;
}

interface ScoringVector {
  name: string;
  target_pattern: string;
  messages: RawVectorMessage[];
  expected: {
    status: string;
    local_corroboration_score: number;
    independent_sources: number;
    flags: string[];
  };
}

interface VectorFile {
  entropy_cases: { pattern: string; expected: number }[];
  scoring_vectors: ScoringVector[];
}

function loadVectors(): VectorFile {
  const vectorPath = process.env.SWARMSEC_TRUST_VECTORS ?? path.resolve(
    process.cwd(),
    "tests",
    "vectors",
    "trust_scoring_vectors.json"
  );
  return JSON.parse(fs.readFileSync(vectorPath, "utf8")) as VectorFile;
}

function hydrateRecord(raw: RawVectorMessage): VerifiedThreatRecord {
  const p = raw.payload;
  const tlpRef = p.tlp === "CLEAR" ? TLP_CLEAR_MARKING_ID : TLP_GREEN_MARKING_ID;
  const payload: StixIndicator | StixOpinion =
    raw.kind === "indicator"
      ? {
          spec_version: "2.1",
          type: "indicator",
          id: String(p.id),
          created: raw.timestamp,
          modified: raw.timestamp,
          ...(typeof p.name === "string" ? { name: p.name } : {}),
          pattern: String(p.pattern),
          pattern_type: "stix",
          valid_from: raw.timestamp,
          object_marking_refs: [tlpRef],
          external_references: (p.external_references as StixIndicator["external_references"]) ?? [],
        }
      : {
          spec_version: "2.1",
          type: "opinion",
          id: String(p.id),
          created: raw.timestamp,
          modified: raw.timestamp,
          opinion: p.opinion as StixOpinion["opinion"],
          object_refs: p.object_refs as string[],
          object_marking_refs: [tlpRef],
        };

  const message: SignedThreatMessage = {
    envelope: {
      schema_version: REPORT_SCHEMA_VERSION,
      credential_id: raw.credential_id,
      sender_public_key_b64: "A".repeat(44),
      sequence_number: 1,
      timestamp: raw.timestamp,
      message_id: raw.message_id,
      payload_hash: computePayloadHash(payload),
    },
    signature: "B".repeat(88),
    payload,
  };
  return { message, counts: true, receivedAt: raw.first_seen };
}

describe("Cross-language parity with Python trust-scoring oracle", () => {
  const vectors = loadVectors();

  it("matches Python get_pattern_entropy_weight on all entropy cases", () => {
    for (const c of vectors.entropy_cases) {
      expect(getPatternEntropyWeight(c.pattern)).toBe(c.expected);
    }
  });

  it("matches Python compute_corroboration_score on every shared vector", () => {
    for (const vec of vectors.scoring_vectors) {
      const records = vec.messages.map(hydrateRecord);
      const summary = computePatternCorroboration(vec.target_pattern, records, {
        nowMs: Date.parse("2026-06-15T00:00:00Z"),
      });
      expect(summary, `Missing summary for ${vec.name}`).not.toBeNull();
      expect(
        {
          status: summary!.statusText,
          local_corroboration_score: summary!.localCorroborationScore,
          independent_sources: summary!.independentSources,
          flags: summary!.flags,
        },
        `Mismatch on vector ${vec.name}`
      ).toEqual(vec.expected);
    }
  });
});

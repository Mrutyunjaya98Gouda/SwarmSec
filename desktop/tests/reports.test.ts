import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { canonicalizeJson } from "@shared/canonicalize";
import {
  computePayloadHash,
  formatAsStixPattern,
  normalizeIndicator,
  REPORT_SCHEMA_VERSION,
  StixIndicatorSchema,
  StixSightingSchema,
  TLP_CLEAR_MARKING_ID,
  TLP_GREEN_MARKING_ID,
  TlpLabelSchema,
  TlpMarkingRefSchema,
  validateSignedMessageStructure,
  type SignedThreatMessage,
  type StixIndicator,
  type StixSighting,
} from "@shared/reports";
import { IdentityKeyStore, verifyCanonicalSignature } from "../main/keyStore";

describe("Constrained STIX 2.1 profile & RFC 8785 signing", () => {
  it("normalizes IPv4, IPv6, domain, URL, and SHA-256 indicators", () => {
    expect(normalizeIndicator("ipv4", " 203.0.113.42 ")).toEqual({ ok: true, value: "203.0.113.42" });
    expect(normalizeIndicator("ipv4", "999.1.1.1").ok).toBe(false);
    expect(normalizeIndicator("domain", "Evil.Example.COM.")).toEqual({
      ok: true,
      value: "evil.example.com",
    });
    expect(normalizeIndicator("url", "https://bad.example/path")).toEqual({
      ok: true,
      value: "https://bad.example/path",
    });
    expect(normalizeIndicator("url", "javascript:alert(1)").ok).toBe(false);
    const hash = "A".repeat(64);
    expect(normalizeIndicator("sha256", hash)).toEqual({ ok: true, value: "a".repeat(64) });
    expect(normalizeIndicator("sha256", "too-short").ok).toBe(false);
  });

  it("enforces AGENTS.md TLP CLEAR/GREEN marking-definition constraint (rejects AMBER and RED)", () => {
    expect(TlpLabelSchema.safeParse("CLEAR").success).toBe(true);
    expect(TlpLabelSchema.safeParse("GREEN").success).toBe(true);
    expect(TlpLabelSchema.safeParse("AMBER").success).toBe(false);
    expect(TlpLabelSchema.safeParse("RED").success).toBe(false);

    expect(TlpMarkingRefSchema.safeParse(TLP_CLEAR_MARKING_ID).success).toBe(true);
    expect(TlpMarkingRefSchema.safeParse(TLP_GREEN_MARKING_ID).success).toBe(true);
    // Official STIX 2.1 TLP:AMBER & TLP:RED IDs must be rejected
    expect(
      TlpMarkingRefSchema.safeParse("marking-definition--f88d31f6-486f-44da-b317-01333bde0b82").success
    ).toBe(false);
    expect(
      TlpMarkingRefSchema.safeParse("marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed").success
    ).toBe(false);
  });

  it("validates STIX 2.1 Indicator + Sighting, canonicalizes with RFC 8785, and verifies Ed25519 signatures", () => {
    expect(canonicalizeJson({ b: 2, a: 1 })).toBe(canonicalizeJson({ a: 1, b: 2 }));

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-keys-"));
    try {
      const ks = new IdentityKeyStore(tmpDir, { allowInsecurePlaintext: true });
      const id = ks.getSummary();
      const now = new Date();
      const indPayload: StixIndicator = {
        spec_version: "2.1",
        type: "indicator",
        id: "indicator--00000001-0000-4000-8000-000000000001",
        created: now.toISOString(),
        modified: now.toISOString(),
        pattern: formatAsStixPattern("ipv4", "203.0.113.42"),
        pattern_type: "stix",
        valid_from: now.toISOString(),
        valid_until: new Date(now.getTime() + 3600_000).toISOString(),
        object_marking_refs: [TLP_GREEN_MARKING_ID],
        external_references: [],
      };
      expect(StixIndicatorSchema.safeParse(indPayload).success).toBe(true);

      const envelope = {
        schema_version: REPORT_SCHEMA_VERSION,
        credential_id: id.peerId,
        sender_public_key_b64: id.publicKeyB64,
        sequence_number: 1,
        timestamp: now.toISOString(),
        message_id: "msg-test-0001",
        payload_hash: computePayloadHash(indPayload),
      };
      const signature = ks.signCanonical(envelope);
      const msg: SignedThreatMessage = { envelope, signature, payload: indPayload };

      expect(validateSignedMessageStructure(msg).ok).toBe(true);
      expect(verifyCanonicalSignature(id.publicKeyB64, envelope, signature)).toBe(true);

      // Sighting object targeting the Indicator
      const sightingPayload: StixSighting = {
        spec_version: "2.1",
        type: "sighting",
        id: "sighting--00000001-0000-4000-8000-000000000002",
        created: now.toISOString(),
        modified: now.toISOString(),
        sighting_of_ref: indPayload.id,
        count: 3,
        object_marking_refs: [TLP_CLEAR_MARKING_ID],
        external_references: [],
      };
      expect(StixSightingSchema.safeParse(sightingPayload).success).toBe(true);

      // Tampering payload invalidates payload hash check
      const tampered: SignedThreatMessage = {
        ...msg,
        payload: { ...indPayload, pattern: "[ipv4-addr:value = '198.51.100.9']" },
      };
      expect(validateSignedMessageStructure(tampered).ok).toBe(false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

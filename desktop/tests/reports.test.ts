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
  TlpMarkingSchema,
  validateSignedMessageStructure,
  type SignedThreatMessage,
  type ThreatReportPayload,
} from "@shared/reports";
import { IdentityKeyStore, verifyCanonicalSignature } from "../main/keyStore";

describe("Indicator normalization and schema constraints", () => {
  it("normalizes IPv4, domain, URL, and SHA-256 indicators", () => {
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

  it("enforces AGENTS.md TLP CLEAR/GREEN constraint (rejects AMBER and RED)", () => {
    expect(TlpMarkingSchema.safeParse("CLEAR").success).toBe(true);
    expect(TlpMarkingSchema.safeParse("GREEN").success).toBe(true);
    expect(TlpMarkingSchema.safeParse("AMBER").success).toBe(false);
    expect(TlpMarkingSchema.safeParse("RED").success).toBe(false);
  });

  it("canonicalizes deterministically per RFC 8785 and verifies Ed25519 signatures", () => {
    expect(canonicalizeJson({ b: 2, a: 1 })).toBe(canonicalizeJson({ a: 1, b: 2 }));

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-keys-"));
    try {
      const ks = new IdentityKeyStore(tmpDir);
      const id = ks.getSummary();
      const now = new Date();
      const payload: ThreatReportPayload = {
        kind: "indicator",
        schemaVersion: REPORT_SCHEMA_VERSION,
        reportId: "report-test-0001",
        indicatorType: "ipv4",
        indicatorValue: "203.0.113.42",
        stixPattern: formatAsStixPattern("ipv4", "203.0.113.42"),
        category: "c2",
        severity: "high",
        tlp: "GREEN",
        timestamp: now.toISOString(),
        expiresAt: new Date(now.getTime() + 3600_000).toISOString(),
      };
      const envelope = {
        schemaVersion: REPORT_SCHEMA_VERSION,
        messageId: "msg-test-0001",
        senderPeerId: id.peerId,
        senderPublicKeyB64: id.publicKeyB64,
        sequenceNumber: 1,
        timestamp: now.toISOString(),
        payloadHash: computePayloadHash(payload),
      };
      const signature = ks.signCanonical(envelope);
      const msg: SignedThreatMessage = { envelope, signature, payload };

      expect(validateSignedMessageStructure(msg).ok).toBe(true);
      expect(verifyCanonicalSignature(id.publicKeyB64, envelope, signature)).toBe(true);

      // Tampering payload invalidates payload hash check
      const tampered: SignedThreatMessage = {
        ...msg,
        payload: { ...payload, indicatorValue: "198.51.100.9" },
      };
      expect(validateSignedMessageStructure(tampered).ok).toBe(false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

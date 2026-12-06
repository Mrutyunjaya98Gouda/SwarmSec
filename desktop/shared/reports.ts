/**
 * Typed, versioned Threat-Intelligence Report & Opinion models (STIX-aligned).
 *
 * Per AGENTS.md:
 * - Constrained TLP markings: CLEAR and GREEN only (no AMBER/RED).
 * - Strict separation between CTI payload and SwarmSec transport envelope.
 * - RFC 8785 canonicalization before Ed25519 signing and SHA-256 payload hashing.
 */

import { z } from "zod";
import { canonicalizeBytes } from "./canonicalize";
import { sha256Hex } from "./hash";

export const REPORT_SCHEMA_VERSION = 1 as const;

export const IndicatorTypeSchema = z.enum(["ipv4", "ipv6", "domain", "url", "sha256"]);
export type IndicatorType = z.infer<typeof IndicatorTypeSchema>;

export const ReportCategorySchema = z.enum([
  "c2",
  "malware",
  "phishing",
  "scanning",
  "exfiltration",
  "other",
]);
export type ReportCategory = z.infer<typeof ReportCategorySchema>;

export const ReportSeveritySchema = z.enum(["low", "medium", "high", "critical"]);
export type ReportSeverity = z.infer<typeof ReportSeveritySchema>;

// Strictly CLEAR and GREEN only (AGENTS.md hard constraint)
export const TlpMarkingSchema = z.enum(["CLEAR", "GREEN"]);
export type TlpMarking = z.infer<typeof TlpMarkingSchema>;

export const OpinionVerdictSchema = z.enum([
  "strongly-agree",
  "agree",
  "neutral",
  "disagree",
  "strongly-disagree",
]);
export type OpinionVerdict = z.infer<typeof OpinionVerdictSchema>;

const IPV4_REGEX =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const IPV6_REGEX = /^([0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}$/i;
const DOMAIN_REGEX = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/i;
const SHA256_REGEX = /^[a-f0-9]{64}$/i;

export function normalizeIndicator(
  indicatorType: IndicatorType,
  rawValue: string
): { ok: true; value: string } | { ok: false; error: string } {
  const trimmed = rawValue.trim();
  if (!trimmed) {
    return { ok: false, error: "Indicator value cannot be empty." };
  }
  if (trimmed.length > 512) {
    return { ok: false, error: "Indicator value exceeds 512 character limit." };
  }

  switch (indicatorType) {
    case "ipv4": {
      if (!IPV4_REGEX.test(trimmed)) {
        return { ok: false, error: "Invalid IPv4 address (expected e.g. 203.0.113.42)." };
      }
      return { ok: true, value: trimmed };
    }
    case "ipv6": {
      if (!IPV6_REGEX.test(trimmed) || !trimmed.includes(":")) {
        return { ok: false, error: "Invalid IPv6 address." };
      }
      return { ok: true, value: trimmed.toLowerCase() };
    }
    case "domain": {
      const cleaned = trimmed.replace(/\.$/, "").toLowerCase();
      if (cleaned.length > 253 || !DOMAIN_REGEX.test(cleaned)) {
        return { ok: false, error: "Invalid domain name (expected e.g. malicious.example)." };
      }
      return { ok: true, value: cleaned };
    }
    case "url": {
      try {
        const parsed = new URL(trimmed);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
          return { ok: false, error: "URL must use http:// or https:// scheme." };
        }
        return { ok: true, value: parsed.toString() };
      } catch {
        return { ok: false, error: "Invalid URL format." };
      }
    }
    case "sha256": {
      const cleaned = trimmed.toLowerCase();
      if (!SHA256_REGEX.test(cleaned)) {
        return { ok: false, error: "Invalid SHA-256 hash (expected exactly 64 hex characters)." };
      }
      return { ok: true, value: cleaned };
    }
  }
}

export function formatAsStixPattern(indicatorType: IndicatorType, normalizedValue: string): string {
  const escaped = normalizedValue.replace(/'/g, "\\'");
  switch (indicatorType) {
    case "ipv4":
      return `[ipv4-addr:value = '${escaped}']`;
    case "ipv6":
      return `[ipv6-addr:value = '${escaped}']`;
    case "domain":
      return `[domain-name:value = '${escaped}']`;
    case "url":
      return `[url:value = '${escaped}']`;
    case "sha256":
      return `[file:hashes.'SHA-256' = '${escaped}']`;
  }
}

export const ThreatReportPayloadSchema = z.object({
  kind: z.literal("indicator"),
  schemaVersion: z.literal(REPORT_SCHEMA_VERSION),
  reportId: z.string().min(8).max(64),
  indicatorType: IndicatorTypeSchema,
  indicatorValue: z.string().min(1).max(512),
  stixPattern: z.string().min(1).max(600),
  category: ReportCategorySchema,
  severity: ReportSeveritySchema,
  tlp: TlpMarkingSchema,
  timestamp: z.string().datetime({ offset: true }),
  expiresAt: z.string().datetime({ offset: true }),
  description: z.string().max(500).optional(),
  evidenceSummary: z.string().max(400).optional(),
  externalRef: z
    .string()
    .max(256)
    .refine((v) => v === "" || /^https?:\/\//i.test(v), "External reference must be an http(s) URL")
    .optional(),
});
export type ThreatReportPayload = z.infer<typeof ThreatReportPayloadSchema>;

export const ThreatOpinionPayloadSchema = z.object({
  kind: z.literal("opinion"),
  schemaVersion: z.literal(REPORT_SCHEMA_VERSION),
  opinionId: z.string().min(8).max(64),
  targetReportId: z.string().min(8).max(64),
  targetIndicatorKey: z.string().min(1).max(600),
  verdict: OpinionVerdictSchema,
  tlp: TlpMarkingSchema,
  timestamp: z.string().datetime({ offset: true }),
  rationale: z.string().max(300).optional(),
});
export type ThreatOpinionPayload = z.infer<typeof ThreatOpinionPayloadSchema>;

export const CtiPayloadSchema = z.discriminatedUnion("kind", [
  ThreatReportPayloadSchema,
  ThreatOpinionPayloadSchema,
]);
export type CtiPayload = z.infer<typeof CtiPayloadSchema>;

export const SignableEnvelopeSchema = z.object({
  schemaVersion: z.literal(REPORT_SCHEMA_VERSION),
  messageId: z.string().min(8).max(64),
  senderPeerId: z.string().regex(/^peer-[a-f0-9]{12}$/),
  senderPublicKeyB64: z.string().min(32).max(128),
  sequenceNumber: z.number().int().positive(),
  timestamp: z.string().datetime({ offset: true }),
  payloadHash: z.string().regex(/^[a-f0-9]{64}$/),
});
export type SignableEnvelope = z.infer<typeof SignableEnvelopeSchema>;

export const SignedThreatMessageSchema = z.object({
  envelope: SignableEnvelopeSchema,
  signature: z.string().min(64).max(256),
  payload: CtiPayloadSchema,
});
export type SignedThreatMessage = z.infer<typeof SignedThreatMessageSchema>;

export interface CreateReportInput {
  indicatorType: IndicatorType;
  indicatorValue: string;
  category: ReportCategory;
  severity: ReportSeverity;
  tlp: TlpMarking;
  ttlHours: number;
  description?: string;
  evidenceSummary?: string;
  externalRef?: string;
}

export interface CreateOpinionInput {
  targetReportId: string;
  targetIndicatorKey: string;
  verdict: OpinionVerdict;
  tlp: TlpMarking;
  rationale?: string;
}

export function computePayloadHash(payload: CtiPayload): string {
  return sha256Hex(canonicalizeBytes(payload));
}

export function indicatorKey(type: IndicatorType, normalizedValue: string): string {
  return `${type}:${normalizedValue}`;
}

export function isReportExpired(payload: ThreatReportPayload, nowMs = Date.now()): boolean {
  const exp = Date.parse(payload.expiresAt);
  return Number.isNaN(exp) || nowMs > exp;
}

export function validateSignedMessageStructure(
  msg: SignedThreatMessage
): { ok: true } | { ok: false; reason: string } {
  const parsed = SignedThreatMessageSchema.safeParse(msg);
  if (!parsed.success) {
    return { ok: false, reason: `Schema validation failed: ${parsed.error.issues[0]?.message ?? "invalid"}` };
  }

  const computedHash = computePayloadHash(msg.payload);
  if (computedHash !== msg.envelope.payloadHash) {
    return { ok: false, reason: "Payload hash mismatch (possible tampering)." };
  }

  if (msg.payload.kind === "indicator") {
    const norm = normalizeIndicator(msg.payload.indicatorType, msg.payload.indicatorValue);
    if (!norm.ok) {
      return { ok: false, reason: norm.error };
    }
    if (norm.value !== msg.payload.indicatorValue) {
      return { ok: false, reason: "Indicator value is not normalized." };
    }
  }

  return { ok: true };
}

/**
 * Constrained STIX 2.1 Profile & SwarmSec Transport Envelope.
 *
 * Per AGENTS.md:
 * - Constrained STIX 2.1 objects: Indicator, Sighting, Observed-Data-lite,
 *   Identity, Marking-Definition (TLP CLEAR & GREEN only — never AMBER/RED),
 *   plus Opinion for corroboration feedback.
 * - Strict separation between CTI payload and SwarmSec transport envelope.
 * - RFC 8785 canonicalization before Ed25519 signing and SHA-256 payload hashing.
 */

import { z } from "zod";
import { canonicalizeBytes } from "./canonicalize";
import { sha256Bytes, sha256Hex } from "./hash";
import { PEER_ID_REGEX } from "./identity";

/** 2: the IDs of messages and objects are derived from their content. */
export const REPORT_SCHEMA_VERSION = 2 as const;

// Official STIX 2.1 TLP Marking-Definition UUIDs (CLEAR & GREEN only — AGENTS.md constraint)
export const TLP_CLEAR_MARKING_ID =
  "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9" as const;
export const TLP_GREEN_MARKING_ID =
  "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da" as const;

export const TlpMarkingRefSchema = z.enum([TLP_CLEAR_MARKING_ID, TLP_GREEN_MARKING_ID]);
export type TlpMarkingRef = z.infer<typeof TlpMarkingRefSchema>;

export const TlpLabelSchema = z.enum(["CLEAR", "GREEN"]);
export type TlpLabel = z.infer<typeof TlpLabelSchema>;

export function tlpLabelToMarkingRef(label: TlpLabel): TlpMarkingRef {
  return label === "CLEAR" ? TLP_CLEAR_MARKING_ID : TLP_GREEN_MARKING_ID;
}

export function markingRefToTlpLabel(ref: TlpMarkingRef): TlpLabel {
  return ref === TLP_CLEAR_MARKING_ID ? "CLEAR" : "GREEN";
}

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

export const OpinionVerdictSchema = z.enum([
  "strongly-agree",
  "agree",
  "neutral",
  "disagree",
  "strongly-disagree",
]);
export type OpinionVerdict = z.infer<typeof OpinionVerdictSchema>;

const IsoTimestampSchema = z
  .string()
  .min(10)
  .max(64)
  .refine((val) => !Number.isNaN(Date.parse(val)), "Invalid ISO-8601 timestamp");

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
      if (!IPV6_REGEX.test(trimmed)) {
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
  const escaped = normalizedValue.replace(/[\\']/g, "\\$&");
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

export function extractDisplayFromPattern(pattern: string): {
  indicatorTypeLabel: string;
  indicatorValue: string;
} {
  const lower = pattern.toLowerCase();
  const quoted = /=\s*'((?:[^'\\]|\\.)+)'/.exec(pattern);
  const val = quoted ? quoted[1].replace(/\\(.)/g, "$1") : pattern;
  if (lower.includes("file:hashes") || lower.includes("sha-256")) {
    return { indicatorTypeLabel: "SHA-256", indicatorValue: val };
  }
  if (lower.includes("url:value")) {
    return { indicatorTypeLabel: "URL", indicatorValue: val };
  }
  if (lower.includes("domain-name:value")) {
    return { indicatorTypeLabel: "DOMAIN", indicatorValue: val };
  }
  if (lower.includes("ipv6-addr:value")) {
    return { indicatorTypeLabel: "IPv6", indicatorValue: val };
  }
  if (lower.includes("ipv4-addr:value")) {
    return { indicatorTypeLabel: "IPv4", indicatorValue: val };
  }
  return { indicatorTypeLabel: "STIX", indicatorValue: val };
}

// ---------------------------------------------------------------------------
// Constrained STIX 2.1 Profile Objects
// ---------------------------------------------------------------------------

export const StixExternalReferenceSchema = z.object({
  source_name: z.string().min(1).max(120),
  url: z
    .string()
    .max(256)
    .refine((v) => /^https?:\/\//i.test(v), "External reference URL must use http:// or https://")
    .optional(),
  external_id: z.string().max(120).optional(),
});
export type StixExternalReference = z.infer<typeof StixExternalReferenceSchema>;

export const StixMarkingDefinitionSchema = z.object({
  spec_version: z.literal("2.1").default("2.1"),
  type: z.literal("marking-definition"),
  id: TlpMarkingRefSchema,
  definition_type: z.literal("tlp"),
  definition: z.object({
    tlp: z.enum(["white", "clear", "green"]),
  }),
});
export type StixMarkingDefinition = z.infer<typeof StixMarkingDefinitionSchema>;

export const StixIdentitySchema = z.object({
  spec_version: z.literal("2.1").default("2.1"),
  type: z.literal("identity"),
  id: z.string().regex(/^identity--[0-9a-zA-Z_-]{4,80}$/),
  created: IsoTimestampSchema,
  modified: IsoTimestampSchema,
  name: z.string().regex(PEER_ID_REGEX),
  identity_class: z.literal("organization"),
});
export type StixIdentity = z.infer<typeof StixIdentitySchema>;

export const StixObservedDataLiteSchema = z.object({
  spec_version: z.literal("2.1").default("2.1"),
  type: z.literal("observed-data"),
  id: z.string().regex(/^observed-data--[0-9a-zA-Z_-]{4,80}$/),
  created: IsoTimestampSchema,
  modified: IsoTimestampSchema,
  first_observed: IsoTimestampSchema,
  last_observed: IsoTimestampSchema,
  number_observed: z.number().int().min(1).max(1_000_000),
  object_marking_refs: z.array(TlpMarkingRefSchema).min(1).max(2),
});
export type StixObservedDataLite = z.infer<typeof StixObservedDataLiteSchema>;

export const StixIndicatorSchema = z.object({
  spec_version: z.literal("2.1").default("2.1"),
  type: z.literal("indicator"),
  id: z.string().regex(/^indicator--[0-9a-zA-Z_-]{4,80}$/),
  created: IsoTimestampSchema,
  modified: IsoTimestampSchema,
  name: z.string().max(200).optional(),
  description: z.string().max(500).optional(),
  indicator_types: z.array(z.string().max(64)).max(8).optional(),
  labels: z.array(z.string().max(64)).max(8).optional(),
  pattern: z.string().min(3).max(600),
  pattern_type: z.literal("stix"),
  valid_from: IsoTimestampSchema,
  valid_until: IsoTimestampSchema.optional(),
  object_marking_refs: z.array(TlpMarkingRefSchema).min(1).max(2),
  external_references: z.array(StixExternalReferenceSchema).max(8).default([]),
});
export type StixIndicator = z.infer<typeof StixIndicatorSchema>;

export const StixSightingSchema = z.object({
  spec_version: z.literal("2.1").default("2.1"),
  type: z.literal("sighting"),
  id: z.string().regex(/^sighting--[0-9a-zA-Z_-]{4,80}$/),
  created: IsoTimestampSchema,
  modified: IsoTimestampSchema,
  sighting_of_ref: z.string().regex(/^indicator--[0-9a-zA-Z_-]{4,80}$/),
  first_seen: IsoTimestampSchema.optional(),
  last_seen: IsoTimestampSchema.optional(),
  count: z.number().int().min(1).max(1_000_000).optional(),
  where_sighted_refs: z.array(z.string().regex(/^identity--[0-9a-zA-Z_-]{4,80}$/)).max(4).optional(),
  observed_data_refs: z
    .array(z.string().regex(/^observed-data--[0-9a-zA-Z_-]{4,80}$/))
    .max(4)
    .optional(),
  description: z.string().max(500).optional(),
  object_marking_refs: z.array(TlpMarkingRefSchema).min(1).max(2),
  external_references: z.array(StixExternalReferenceSchema).max(8).default([]),
});
export type StixSighting = z.infer<typeof StixSightingSchema>;

export const StixOpinionSchema = z.object({
  spec_version: z.literal("2.1").default("2.1"),
  type: z.literal("opinion"),
  id: z.string().regex(/^opinion--[0-9a-zA-Z_-]{4,80}$/),
  created: IsoTimestampSchema,
  modified: IsoTimestampSchema,
  opinion: OpinionVerdictSchema,
  explanation: z.string().max(300).optional(),
  object_refs: z.array(z.string().min(8).max(100)).min(1).max(8),
  object_marking_refs: z.array(TlpMarkingRefSchema).min(1).max(2),
});
export type StixOpinion = z.infer<typeof StixOpinionSchema>;

export const CtiPayloadSchema = z.discriminatedUnion("type", [
  StixIndicatorSchema,
  StixSightingSchema,
  StixOpinionSchema,
]);
export type CtiPayload = z.infer<typeof CtiPayloadSchema>;

// ---------------------------------------------------------------------------
// Separate SwarmSec Transport Envelope (never merged into STIX payload)
// ---------------------------------------------------------------------------

export const MessageIdSchema = z.string().regex(/^msg-[0-9a-f]{64}$/);

export const SignableEnvelopeSchema = z.object({
  schema_version: z.literal(REPORT_SCHEMA_VERSION),
  credential_id: z.string().min(3).max(128),
  sender_public_key_b64: z.string().min(16).max(128),
  sequence_number: z.number().int().positive(),
  timestamp: IsoTimestampSchema,
  message_id: z.string().min(4).max(100),
  payload_hash: z.string().regex(/^[a-f0-9]{64}$/i),
  registrar_credential_id: z.string().min(4).max(128).optional(),
});
export type SignableEnvelope = z.infer<typeof SignableEnvelopeSchema>;

export const SignedThreatMessageSchema = z.object({
  envelope: SignableEnvelopeSchema,
  signature: z.string().min(16).max(256),
  payload: CtiPayloadSchema,
});
export type SignedThreatMessage = z.infer<typeof SignedThreatMessageSchema>;

export interface CreateReportInput {
  indicatorType: IndicatorType;
  indicatorValue: string;
  category: ReportCategory;
  severity: ReportSeverity;
  tlp: TlpLabel;
  ttlHours: number;
  description?: string;
  externalRef?: string;
}

export interface CreateSightingInput {
  sightingOfRef: string;
  count?: number;
  tlp: TlpLabel;
  description?: string;
  externalRef?: string;
}

export interface CreateOpinionInput {
  targetObjectId: string;
  verdict: OpinionVerdict;
  tlp: TlpLabel;
  explanation?: string;
}

export function computePayloadHash(payload: CtiPayload): string {
  return sha256Hex(canonicalizeBytes(payload));
}

type WithoutId<T> = T extends unknown ? Omit<T, "id"> : never;

/**
 * The ID that this sender must give to this object. Opinions and sightings name a report by its
 * ID. If the sender could choose it, one ID could stand for different reports on different peers.
 * The sender is part of it, so a copy of a report under another key can't take its ID.
 */
export function deriveObjectId(senderPublicKeyB64: string, object: WithoutId<CtiPayload>): string {
  const { id: _ignored, ...content } = object as CtiPayload;
  const hash = sha256Bytes(
    canonicalizeBytes({ type: "swarmsec-object-v2", sender: senderPublicKeyB64, object: content })
  ).slice(0, 16);
  // STIX needs a UUID. Version 8 is the one for custom hashes (RFC 9562).
  hash[6] = (hash[6] & 0x0f) | 0x80;
  hash[8] = (hash[8] & 0x3f) | 0x80;
  const hex = Array.from(hash, (b) => b.toString(16).padStart(2, "0")).join("");
  const uuid = hex.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
  return `${object.type}--${uuid}`;
}

export function deriveMessageId(envelope: Omit<SignableEnvelope, "message_id">): string {
  const { message_id: _ignored, ...content } = envelope as SignableEnvelope;
  return `msg-${sha256Hex(canonicalizeBytes(content))}`;
}

export function validateSignedMessageStructure(
  msg: SignedThreatMessage
): { ok: true } | { ok: false; reason: string } {
  const parsed = SignedThreatMessageSchema.safeParse(msg);
  if (!parsed.success) {
    return {
      ok: false,
      reason: `STIX/Envelope schema validation failed: ${parsed.error.issues[0].message}`,
    };
  }

  const computedHash = computePayloadHash(msg.payload);
  if (computedHash !== msg.envelope.payload_hash.toLowerCase()) {
    return { ok: false, reason: "Payload hash mismatch (possible tampering)." };
  }
  if (
    msg.payload.id !== deriveObjectId(msg.envelope.sender_public_key_b64, msg.payload) ||
    msg.envelope.message_id !== deriveMessageId(msg.envelope)
  ) {
    return { ok: false, reason: "ID does not belong to this content." };
  }

  return { ok: true };
}

/** Everything that reads text from another computer or from a person, with random input too. */

import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import { canonicalizeJson } from "@shared/canonicalize";
import { sha256Hex } from "@shared/hash";
import { shortPeerId } from "@shared/identity";
import {
  detectInviteKind,
  formatInternetInviteToken,
  hexDigestToBase64Url,
  parseInternetInviteToken,
  parseInviteToken,
  parseSignalingMessage,
  PROTOCOL_VERSION,
  reconnectDelayMs,
} from "@shared/protocol";
import { redactValue } from "@shared/redaction";
import { normalizeRegistrarUrl } from "@shared/registrar";
import { normalizeRelayWssUrl, parseRelayWireMessage, RELAY_PROTOCOL_VERSION } from "@shared/relayProtocol";
import {
  extractDisplayFromPattern,
  formatAsStixPattern,
  IndicatorTypeSchema,
  markingRefToTlpLabel,
  normalizeIndicator,
  tlpLabelToMarkingRef,
} from "@shared/reports";
import { getPatternEntropyWeight } from "@shared/trust";
import {
  MAX_RELAY_FRAME_BYTES,
  parseRelayWireMessage as parseInRelay,
  verifyCanonicalEd25519,
} from "../../relay/src/protocol";
import { decryptFramePayload, derivePairwiseKey, encryptFramePayload, generateX25519KeyPair } from "../main/e2ee";
import { normalizeHostWssUrl } from "../main/lanClient";
import { TransparencyLogEntrySchema } from "@shared/registrar";
import { VerifiedLog } from "../main/registrarLog";

const secret = "SWARM-ABCD-1234-WXYZ-0000";
const roomId = `room-${"a".repeat(32)}`;
const pin = hexDigestToBase64Url("0f".repeat(32));
const encode = (text: string) => Buffer.from(text).toString("base64url");

describe("invites", () => {
  it("come back from their text as they were", async () => {
    await fc.assert(
      fc.property(fc.uint8Array({ minLength: 32, maxLength: 32 }), fc.webUrl({ validSchemes: ["wss"] }), (key, relayUrl) => {
        const hex = Buffer.from(key).toString("hex");
        const invite = { secret, roomId, hostKeyPinB64Url: hexDigestToBase64Url(hex), relayUrl };
        const parsed = parseInternetInviteToken(` ${formatInternetInviteToken(invite)}\n`);
        expect(parsed).toMatchObject({ ok: true, secret, roomId, hostKeyFingerprintHex: hex });
        expect(parsed.ok && parsed.relayUrl).toContain(new URL(relayUrl).hostname);
      })
    );
  });

  it("are refused with a reason, whatever the text", async () => {
    await fc.assert(
      fc.property(
        fc.string(),
        fc.constantFrom("", `${secret}.`, `${secret}.net.${roomId}.${pin}.`),
        (text, start) => {
          for (const parsed of [parseInviteToken(start + text), parseInternetInviteToken(start + text)]) {
            if (!parsed.ok) expect(parsed.error).not.toBe("");
          }
          detectInviteKind(start + text);
        }
      )
    );
    for (const [token, error] of [
      [`${secret}.${pin}.x`, /must have format/],
      [`SWARM-1.net.${roomId}.${pin}`, /secret format/],
      [`${secret}.lan.${roomId}.${pin}`, /marker/],
      [`${secret}.net.room-1.${pin}`, /room ID/],
      [`${secret}.net.${roomId}.${pin}x`, /key pin/],
      [`${secret}.net.${roomId}.${pin}.a`, /Malformed embedded/],
      [`${secret}.net.${roomId}.${pin}.${encode("no address")}`, /not a valid URL/],
      [`${secret}.net.${roomId}.${pin}.${encode("ws://relay.example")}`, /must use encrypted/],
    ] as const) {
      const parsed = parseInternetInviteToken(token);
      expect(!parsed.ok && parsed.error, token).toMatch(error);
    }
    expect(parseInviteToken(`SWARM-1.${pin}`)).toMatchObject({ ok: false });
    expect(parseInviteToken(`${secret}.short`)).toMatchObject({ ok: false });
  });

  it("are not made from wrong parts", () => {
    const good = { secret, roomId, hostKeyPinB64Url: pin };
    for (const wrong of [{ secret: "x" }, { roomId: "x" }, { hostKeyPinB64Url: "x" }, { relayUrl: "ws://x" }]) {
      expect(() => formatInternetInviteToken({ ...good, ...wrong })).toThrow();
    }
    expect(() => hexDigestToBase64Url("0f")).toThrow(/64-char/);
    expect(formatInternetInviteToken({ ...good, relayUrl: " " })).toBe(`${secret}.net.${roomId}.${pin}`);
  });

  it("show which kind they are", () => {
    expect(detectInviteKind(" ")).toBe("unknown");
    expect(detectInviteKind("a.b")).toBe("unknown");
    expect(detectInviteKind(`${secret.toLowerCase()}.${pin}`)).toBe("lan");
    expect(detectInviteKind(`${secret}.net.${roomId}.${pin}`)).toBe("internet");
  });
});

describe("messages", () => {
  const timestamp = "2026-10-01T00:00:00Z";
  const json = fc.jsonValue();
  const parsers = [
    [parseSignalingMessage, PROTOCOL_VERSION, "heartbeat_ack"],
    [parseRelayWireMessage, RELAY_PROTOCOL_VERSION, "relay_ping"],
    [parseInRelay, RELAY_PROTOCOL_VERSION, "relay_ping"],
  ] as const;

  it.each(parsers)("%o accepts text and bytes, and refuses everything else without an exception", async (parse, v, type) => {
    const good = JSON.stringify({ v, type, timestamp });
    expect(parse(good)).toMatchObject({ ok: true, data: { type } });
    expect(parse(Buffer.from(good))).toMatchObject({ ok: true, data: { type } });
    expect(parse(" ".repeat(MAX_RELAY_FRAME_BYTES + 1))).toMatchObject({ ok: false });
    expect(parse(good.replace(timestamp, "yesterday"))).toMatchObject({ ok: false });
    await fc.assert(
      fc.property(fc.oneof(fc.string(), json.map((value) => JSON.stringify(value))), (text) => {
        expect(parse(text).ok).toBe(false);
        expect(parse(Buffer.from(text)).ok).toBe(false);
      })
    );
    // One field changed.
    await fc.assert(
      fc.property(fc.constantFrom("v", "type", "timestamp", "x"), json, (field, value) => {
        const parsed = parse(JSON.stringify({ v, type, timestamp, [field]: value }));
        expect(typeof parsed.ok).toBe("boolean");
        if (parsed.ok) expect(parsed.data).not.toHaveProperty("x");
      })
    );
  });

  it("are not signed if they have no canonical form, and no junk is a signature", async () => {
    expect(() => canonicalizeJson(undefined)).toThrow(/canonicalization/);
    expect(verifyCanonicalEd25519(undefined, "", "")).toBe(false);
    await fc.assert(
      fc.property(json, fc.base64String(), fc.base64String(), (payload, signature, key) => {
        expect(verifyCanonicalEd25519(payload, signature, key)).toBe(false);
      })
    );
  });

  it("of the registrar's log are refused, whatever they contain", async () => {
    await fc.assert(
      fc.property(json, fc.uint8Array({ minLength: 3, maxLength: 40 }), (value, bytes) => {
        for (const payload of [Buffer.from(` ${JSON.stringify(value)} `), Buffer.from(bytes)]) {
          const prev = "0".repeat(64);
          const entry = TransparencyLogEntrySchema.parse({
            index: 0,
            payload_canonical: payload.toString("base64"),
            prev_hash: prev,
            entry_hash: sha256Hex(Buffer.concat([Buffer.from(prev, "hex"), payload])),
          });
          const keys = [1, 2, 3].map((n) => Buffer.alloc(32, n).toString("base64"));
          expect(() => new VerifiedLog(keys).extend([entry])).toThrow(/entry 0|Entry 0/);
        }
      })
    );
  });
});

describe("encrypted frames", () => {
  const aad = { roomId, fromPeerId: "a", toPeerId: "b", scope: "group", keyEpoch: 1 } as const;
  const key = Buffer.alloc(32, 7);

  it("open only as they were sealed", async () => {
    await fc.assert(
      fc.property(fc.jsonValue(), fc.nat(), fc.integer({ min: 1, max: 255 }), (value, position, change) => {
        const sealed = encryptFramePayload(key, value, aad);
        expect(JSON.stringify(decryptFramePayload(key, sealed, aad))).toBe(JSON.stringify(value));
        const bytes = Buffer.from(sealed.ciphertextB64, "base64");
        bytes[position % bytes.length] ^= change;
        const changed = { ...sealed, ciphertextB64: bytes.toString("base64") };
        expect(() => decryptFramePayload(key, changed, aad)).toThrow();
        expect(() => decryptFramePayload(key, sealed, { ...aad, keyEpoch: 2 })).toThrow();
      })
    );
  });

  it("need keys and lengths that are right", () => {
    const sealed = encryptFramePayload(key, 1, aad);
    expect(() => encryptFramePayload(key.subarray(1), 1, aad)).toThrow(/32 bytes/);
    expect(() => decryptFramePayload(key.subarray(1), sealed, aad)).toThrow(/32 bytes/);
    // A short tag would be easy to guess.
    expect(() => decryptFramePayload(key, { ...sealed, tagB64: sealed.tagB64.slice(0, 8) }, aad)).toThrow(/length/);
    expect(() => decryptFramePayload(key, { ...sealed, ivB64: "AAAA" }, aad)).toThrow(/length/);
    const { privateKey } = generateX25519KeyPair();
    const ed25519 = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
    expect(() => derivePairwiseKey(privateKey, ed25519, roomId, "a", "b")).toThrow(/X25519/);
  });
});

describe("addresses", () => {
  it("of hosts, relays and registrars are encrypted or refused", async () => {
    await fc.assert(
      fc.property(fc.oneof(fc.string(), fc.webUrl(), fc.domain()), (text) => {
        for (const [normalize, scheme] of [
          [normalizeHostWssUrl, /^wss:/],
          [normalizeRelayWssUrl, /^wss:/],
          [normalizeRegistrarUrl, /^https:|^http:\/\/(localhost|127\.0\.0\.1|\[::1\])/],
        ] as const) {
          let result: string;
          try {
            result = normalize(text);
          } catch {
            continue;
          }
          expect(result).toMatch(scheme);
        }
      })
    );
    expect(normalizeHostWssUrl("192.168.1.2")).toBe("wss://192.168.1.2:9443/");
    expect(() => normalizeHostWssUrl(" ")).toThrow(/required/);
    expect(() => normalizeHostWssUrl("a b")).toThrow(/format/);
    expect(normalizeRelayWssUrl("https://relay.example/")).toBe("wss://relay.example");
    expect(() => normalizeRelayWssUrl("")).toThrow(/required/);
    expect(() => normalizeRelayWssUrl("a b")).toThrow(/Invalid/);
    expect(normalizeRegistrarUrl("registrar.example")).toBe("https://registrar.example");
    expect(() => normalizeRegistrarUrl("https://")).toThrow(/Invalid/);
  });
});

describe("indicators", () => {
  const types = IndicatorTypeSchema.options;

  it("keep their value in a pattern, also with quotes and backslashes", async () => {
    await fc.assert(
      fc.property(fc.constantFrom(...types), fc.string({ minLength: 1 }), (type, value) => {
        const pattern = formatAsStixPattern(type, value);
        const shown = extractDisplayFromPattern(pattern);
        if (!/[\n\r\u2028\u2029]/.test(value)) expect(shown.indicatorValue).toBe(value);
        // Nothing in the value may end the quoted text.
        expect(pattern.replace(/\\./gs, "").match(/'/g)).toHaveLength(type === "sha256" ? 4 : 2);
        expect(getPatternEntropyWeight(pattern)).toBeGreaterThan(0);
      })
    );
  });

  it("are normalized once and for all, or refused", async () => {
    await fc.assert(
      fc.property(
        fc.constantFrom(...types),
        fc.oneof(fc.string(), fc.ipV4(), fc.ipV6(), fc.domain(), fc.webUrl(), fc.stringMatching(/^[a-fA-F0-9]{64}$/)),
        (type, text) => {
          const once = normalizeIndicator(type, text);
          if (once.ok) expect(normalizeIndicator(type, once.value)).toEqual(once);
        }
      )
    );
    const refused = [
      ["ipv4", " "], ["ipv4", "1.2.3.256"], ["ipv4", "x".repeat(513)], ["ipv6", "::g"], ["ipv6", "abcd"],
      ["domain", "-a.example"], ["domain", `${"a.".repeat(127)}example`], ["url", "ftp://a.example"], ["url", "a b"],
      ["sha256", "ab"],
    ] as const;
    for (const [type, text] of refused) expect(normalizeIndicator(type, text), text).toMatchObject({ ok: false });
    expect(normalizeIndicator("ipv6", "2001:DB8::1")).toEqual({ ok: true, value: "2001:db8::1" });
  });

  it("have a label for every type, and both sharing marks", () => {
    const labels = types.map((type) => extractDisplayFromPattern(formatAsStixPattern(type, "x")).indicatorTypeLabel);
    expect(labels).toEqual(["IPv4", "IPv6", "DOMAIN", "URL", "SHA-256"]);
    expect(extractDisplayFromPattern("[mutex:name EXISTS]")).toEqual({
      indicatorTypeLabel: "STIX",
      indicatorValue: "[mutex:name EXISTS]",
    });
    for (const label of ["CLEAR", "GREEN"] as const) {
      expect(markingRefToTlpLabel(tlpLabelToMarkingRef(label))).toBe(label);
    }
  });
});

it("logs do not follow endless structures, and look into lists", () => {
  const circle: Record<string, unknown> = {};
  circle.again = circle;
  expect(JSON.stringify(redactValue(circle))).toContain("[TRUNCATED]");
  expect(JSON.stringify(redactValue([{ invite: `${secret}.${pin}` }]))).not.toContain(secret);
});

it("shortens peer IDs for labels, and gives up reconnecting at some point", () => {
  expect(shortPeerId("peer-1")).toBe("peer-1");
  expect(shortPeerId(`peer-${"0".repeat(32)}`)).toHaveLength(18);
  expect(reconnectDelayMs(0)).toBe(1_500);
  expect(reconnectDelayMs(1_000)).toBeNull();
});

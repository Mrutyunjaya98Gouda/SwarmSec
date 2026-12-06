import { describe, expect, it } from "vitest";
import {
  MAX_DIRECT_MESH_PEERS,
  MAX_SESSION_PEERS,
  MAX_SIGNALING_MESSAGE_BYTES,
  parseInviteToken,
  parseSignalingMessage,
  PROTOCOL_VERSION,
} from "@shared/protocol";
import { redactString, redactValue } from "@shared/redaction";

describe("Signaling message & invite token validation", () => {
  it("accepts a valid heartbeat signaling frame and documents host-inclusive peer caps", () => {
    expect(MAX_DIRECT_MESH_PEERS).toBe(8);
    expect(MAX_SESSION_PEERS).toBe(32);

    const raw = JSON.stringify({
      v: PROTOCOL_VERSION,
      type: "heartbeat",
      peerId: "peer-0123456789ab",
      timestamp: new Date().toISOString(),
    });
    const res = parseSignalingMessage(raw);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.data.type).toBe("heartbeat");
    }
  });

  it("parses pinned invite tokens preserving case-sensitive base64url TLS fingerprint", () => {
    const b64UrlPin = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE";
    expect(b64UrlPin).toHaveLength(43);

    const parsed = parseInviteToken(` swarm-abcd-ef23-gh45-jk67.${b64UrlPin} `);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.secret).toBe("SWARM-ABCD-EF23-GH45-JK67");
      expect(parsed.pinB64Url).toBe(b64UrlPin);
      expect(parsed.certFingerprintHex).toHaveLength(64);
    }

    expect(parseInviteToken("SWARM-ABCD-EF23-GH45-JK67").ok).toBe(false);
    expect(parseInviteToken(`SWARM-BAD.${b64UrlPin}`).ok).toBe(false);
    expect(parseInviteToken("SWARM-ABCD-EF23-GH45-JK67.shortpin").ok).toBe(false);
  });

  it("rejects frames exceeding MAX_SIGNALING_MESSAGE_BYTES", () => {
    const huge = "x".repeat(MAX_SIGNALING_MESSAGE_BYTES + 100);
    const res = parseSignalingMessage(huge);
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error).toContain("byte limit");
    }
  });

  it("rejects malformed JSON, invalid peerIds, and unknown message types", () => {
    expect(parseSignalingMessage("{not json").ok).toBe(false);
    expect(parseSignalingMessage(JSON.stringify({ v: 1, type: "unknown_op" })).ok).toBe(false);
    const badId = parseSignalingMessage(
      JSON.stringify({
        v: PROTOCOL_VERSION,
        type: "heartbeat",
        peerId: "not-a-valid-peer-id",
        timestamp: new Date().toISOString(),
      })
    );
    expect(badId.ok).toBe(false);
  });
});

describe("Secret redaction", () => {
  it("redacts pinned invite tokens and private keys from strings and objects", () => {
    const pin = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE";
    const s = redactString(`Join with SWARM-ABCD-EF23-GH45-JK67.${pin} now`);
    expect(s).not.toContain("ABCD-EF23");
    expect(s).not.toContain(pin);
    expect(s).toContain("SWARM-[REDACTED]");

    const obj = redactValue({
      inviteCode: `SWARM-ABCD-EF23-GH45-JK67.${pin}`,
      privateKeyPem: "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----",
      peerId: "peer-0123456789ab",
    }) as Record<string, unknown>;

    expect(obj.inviteCode).toBe("[REDACTED]");
    expect(obj.privateKeyPem).toBe("[REDACTED]");
    expect(obj.peerId).toBe("peer-0123456789ab");
  });
});

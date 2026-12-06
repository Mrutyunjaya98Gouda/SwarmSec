import { describe, expect, it } from "vitest";
import {
  MAX_SIGNALING_MESSAGE_BYTES,
  parseSignalingMessage,
  PROTOCOL_VERSION,
} from "@shared/protocol";
import { redactString, redactValue } from "@shared/redaction";

describe("Signaling message validation", () => {
  it("accepts a valid heartbeat signaling frame", () => {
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

  it("rejects frames exceeding MAX_SIGNALING_MESSAGE_BYTES", () => {
    const huge = "x".repeat(MAX_SIGNALING_MESSAGE_BYTES + 100);
    const res = parseSignalingMessage(huge);
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error).toContain("byte limit");
    }
  });

  it("rejects malformed JSON and unknown message types", () => {
    expect(parseSignalingMessage("{not json").ok).toBe(false);
    expect(parseSignalingMessage(JSON.stringify({ v: 1, type: "unknown_op" })).ok).toBe(false);
  });

  it("rejects invalid peerId formats", () => {
    const res = parseSignalingMessage(
      JSON.stringify({
        v: PROTOCOL_VERSION,
        type: "heartbeat",
        peerId: "not-a-valid-peer-id",
        timestamp: new Date().toISOString(),
      })
    );
    expect(res.ok).toBe(false);
  });
});

describe("Secret redaction", () => {
  it("redacts invite codes and private keys from strings and objects", () => {
    const s = redactString("Join with SWARM-ABCD-EF23-GH45-JK67 now");
    expect(s).not.toContain("ABCD-EF23");
    expect(s).toContain("SWARM-[REDACTED]");

    const obj = redactValue({
      inviteCode: "SWARM-ABCD-EF23-GH45-JK67",
      privateKeyPem: "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----",
      peerId: "peer-0123456789ab",
    }) as Record<string, unknown>;

    expect(obj.inviteCode).toBe("[REDACTED]");
    expect(obj.privateKeyPem).toBe("[REDACTED]");
    expect(obj.peerId).toBe("peer-0123456789ab");
  });
});

import { describe, expect, it } from "vitest";
import {
  detectInviteKind,
  formatInternetInviteToken,
  hexDigestToBase64Url,
  MAX_DIRECT_MESH_PEERS,
  MAX_SESSION_PEERS,
  MAX_SIGNALING_MESSAGE_BYTES,
  parseInternetInviteToken,
  parseInviteToken,
  parseSignalingMessage,
  PROTOCOL_VERSION,
} from "@shared/protocol";
import {
  normalizeRelayWssUrl,
  parseRelayWireMessage,
  RELAY_PROTOCOL_VERSION,
} from "@shared/relayProtocol";
import { redactString, redactValue } from "@shared/redaction";

describe("Signaling message & invite token validation", () => {
  it("accepts a valid heartbeat signaling frame and documents host-inclusive peer caps", () => {
    expect(MAX_DIRECT_MESH_PEERS).toBe(8);
    expect(MAX_SESSION_PEERS).toBe(32);

    const raw = JSON.stringify({
      v: PROTOCOL_VERSION,
      type: "heartbeat",
      peerId: "peer-0123456789ab00000000000000000000",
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
      peerId: "peer-0123456789ab00000000000000000000",
    }) as Record<string, unknown>;

    expect(obj.inviteCode).toBe("[REDACTED]");
    expect(obj.privateKeyPem).toBe("[REDACTED]");
    expect(obj.peerId).toBe("peer-0123456789ab00000000000000000000");
  });

  it("redacts internet invite tokens and E2EE/TURN secret keys", () => {
    const pin = hexDigestToBase64Url("a".repeat(64));
    const token = formatInternetInviteToken({
      secret: "SWARM-ABCD-EF23-GH45-JK67",
      roomId: "room-" + "0123456789abcdef".repeat(2),
      hostKeyPinB64Url: pin,
      relayUrl: "wss://relay.swarmsec.example:8443",
    });

    const redacted = redactString(`Connect with ${token} immediately`);
    expect(redacted).toContain("SWARM-[REDACTED]");
    expect(redacted).not.toContain("ABCD-EF23");
    expect(redacted).not.toContain("room-01234567");
    expect(redacted).not.toContain(pin);

    const obj = redactValue({
      groupKeyB64: "SUPER_SECRET_GROUP_KEY",
      credential: "turn-secret-pass",
      peerId: "peer-0123456789ab00000000000000000000",
    }) as Record<string, unknown>;
    expect(obj.groupKeyB64).toBe("[REDACTED]");
    expect(obj.credential).toBe("[REDACTED]");
    expect(obj.peerId).toBe("peer-0123456789ab00000000000000000000");
  });
});

describe("Internet invite tokens and relay wire protocol", () => {
  it("formats, detects, and parses internet invite tokens with and without embedded wss:// relay URL", () => {
    const hexPin = "0123456789abcdef".repeat(4);
    const pinB64Url = hexDigestToBase64Url(hexPin);
    const roomId = "room-0123456789abcdef0123456789abcdef";

    const tokenNoRelay = formatInternetInviteToken({
      secret: "swarm-abcd-ef23-gh45-jk67",
      roomId,
      hostKeyPinB64Url: pinB64Url,
    });
    expect(detectInviteKind(tokenNoRelay)).toBe("internet");
    const parsedNoRelay = parseInternetInviteToken(tokenNoRelay);
    expect(parsedNoRelay.ok).toBe(true);
    if (parsedNoRelay.ok) {
      expect(parsedNoRelay.secret).toBe("SWARM-ABCD-EF23-GH45-JK67");
      expect(parsedNoRelay.roomId).toBe(roomId);
      expect(parsedNoRelay.hostKeyFingerprintHex).toBe(hexPin);
      expect(parsedNoRelay.relayUrl).toBeUndefined();
    }

    const tokenWithRelay = formatInternetInviteToken({
      secret: "SWARM-ABCD-EF23-GH45-JK67",
      roomId,
      hostKeyPinB64Url: pinB64Url,
      relayUrl: "wss://relay.swarmsec.example/",
    });
    const parsedWithRelay = parseInternetInviteToken(tokenWithRelay);
    expect(parsedWithRelay.ok).toBe(true);
    if (parsedWithRelay.ok) {
      expect(parsedWithRelay.relayUrl).toBe("wss://relay.swarmsec.example");
    }

    // Plaintext ws:// in embedded relay URL is rejected
    const wsEncoded = Buffer.from("ws://evil.example:8080", "utf8")
      .toString("base64")
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    const forged = `${tokenNoRelay}.${wsEncoded}`;
    const rejected = parseInternetInviteToken(forged);
    expect(rejected.ok).toBe(false);
  });

  it("enforces wss:// on normalizeRelayWssUrl and validates relay wire frames", () => {
    expect(normalizeRelayWssUrl("relay.swarmsec.example:8443")).toBe(
      "wss://relay.swarmsec.example:8443"
    );
    expect(normalizeRelayWssUrl("https://relay.swarmsec.example/")).toBe(
      "wss://relay.swarmsec.example"
    );
    expect(() => normalizeRelayWssUrl("ws://relay.swarmsec.example")).toThrow(/wss:\/\//i);
    expect(() => normalizeRelayWssUrl("http://relay.swarmsec.example")).toThrow(/wss:\/\//i);

    const frame = parseRelayWireMessage(
      JSON.stringify({
        v: RELAY_PROTOCOL_VERSION,
        type: "relay_encrypted_frame",
        roomId: "room-0123456789abcdef0123456789abcdef",
        fromPeerId: "peer-0123456789ab00000000000000000000",
        scope: "group",
        keyEpoch: 1,
        ivB64: "AAAAAAAAAAAAAAAA",
        ciphertextB64: "Q0lQSEVSVEVYVF9QQVlMT0FE",
        tagB64: "VEVTVF9BVVRIX1RBRw==",
      })
    );
    expect(frame.ok).toBe(true);

    const oversized = parseRelayWireMessage("x".repeat(MAX_SIGNALING_MESSAGE_BYTES + 10));
    expect(oversized.ok).toBe(false);
  });
});

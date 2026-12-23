import { describe, expect, it } from "vitest";
import {
  decryptFramePayload,
  derivePairwiseKey,
  encryptFramePayload,
  generateGroupKey,
  generateX25519KeyPair,
} from "../main/e2ee";

describe("Host-Blind E2EE (X25519 + HKDF-SHA256 + AES-256-GCM)", () => {
  it("derives identical pairwise keys on both sides regardless of argument order and separates domains by room", () => {
    const host = generateX25519KeyPair();
    const joiner = generateX25519KeyPair();
    const roomA = "room-0123456789abcdef0123456789abcdef";
    const roomB = "room-fedcba9876543210fedcba9876543210";

    const kHost = derivePairwiseKey(
      host.privateKey,
      joiner.publicKeyB64,
      roomA,
      "peer-aaaaaaaaaaaa00000000000000000000",
      "peer-bbbbbbbbbbbb00000000000000000000"
    );
    const kJoiner = derivePairwiseKey(
      joiner.privateKey,
      host.publicKeyB64,
      roomA,
      "peer-bbbbbbbbbbbb00000000000000000000",
      "peer-aaaaaaaaaaaa00000000000000000000"
    );
    const kOtherRoom = derivePairwiseKey(
      host.privateKey,
      joiner.publicKeyB64,
      roomB,
      "peer-aaaaaaaaaaaa00000000000000000000",
      "peer-bbbbbbbbbbbb00000000000000000000"
    );

    expect(kHost).toHaveLength(32);
    expect(kHost.equals(kJoiner)).toBe(true);
    expect(kHost.equals(kOtherRoom)).toBe(false);
  });

  it("encrypts and decrypts payloads with AES-256-GCM and rejects tampered ciphertext or AAD", () => {
    const groupKey = generateGroupKey();
    const aad = {
      roomId: "room-0123456789abcdef0123456789abcdef",
      fromPeerId: "peer-11111111111100000000000000000000",
      toPeerId: "*",
      scope: "group" as const,
      keyEpoch: 1,
    };
    const secretPayload = { type: "relay_threat_message", indicator: "203.0.113.42" };

    const enc = encryptFramePayload(groupKey, secretPayload, aad);
    expect(enc.ciphertextB64).not.toContain("203.0.113.42");

    const decrypted = decryptFramePayload(groupKey, enc, aad);
    expect(decrypted).toEqual(secretPayload);

    // Tampered AAD (different keyEpoch or sender) must fail authentication
    expect(() =>
      decryptFramePayload(groupKey, enc, { ...aad, keyEpoch: 2 })
    ).toThrow();
    expect(() =>
      decryptFramePayload(groupKey, enc, { ...aad, fromPeerId: "peer-22222222222200000000000000000000" })
    ).toThrow();

    // Tampered ciphertext must fail authentication
    const tamperedBytes = Buffer.from(enc.ciphertextB64, "base64");
    tamperedBytes[0] ^= 0xff;
    expect(() =>
      decryptFramePayload(
        groupKey,
        { ...enc, ciphertextB64: tamperedBytes.toString("base64") },
        aad
      )
    ).toThrow();

    // Wrong key (rotated epoch) must fail authentication
    const nextGroupKey = generateGroupKey();
    expect(() => decryptFramePayload(nextGroupKey, enc, aad)).toThrow();
  });
});

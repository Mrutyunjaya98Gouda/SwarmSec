import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import { canonicalizeBytes } from "@shared/canonicalize";
import { normalizeRegistrarUrl, type RegistrarCredential } from "@shared/registrar";
import {
  computeLogEntryHash,
  credentialSignableFields,
  isCredentialExpired,
  raw32B64ToSpkiDerB64,
  spkiDerB64ToRaw32B64,
  statusUpdateSignableFields,
  verifyLogEntryHash,
  verifyMerkleInclusionProof,
  verifyRegistrarCredential,
  verifyRegistrarStatusUpdate,
} from "../main/registrarCrypto";

function makeEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spkiB64 = (publicKey.export({ type: "spki", format: "der" }) as Buffer).toString("base64");
  const raw32B64 = spkiDerB64ToRaw32B64(spkiB64);
  return { privateKey, publicKey, spkiB64, raw32B64 };
}

function signCanonicalObj(privateKey: crypto.KeyObject, payload: unknown): string {
  const canonical = canonicalizeBytes(payload);
  return crypto.sign(null, Buffer.from(canonical), privateKey).toString("base64");
}

function merklePair(leftHex: string, rightHex: string): string {
  return crypto
    .createHash("sha256")
    .update(Buffer.from(leftHex, "hex"))
    .update(Buffer.from(rightHex, "hex"))
    .digest("hex");
}

describe("Registrar cross-language cryptography & Merkle proof verification", () => {
  it("converts losslessly between 44-byte SPKI DER and raw 32-byte Ed25519 keys", () => {
    const kp = makeEd25519Keypair();
    expect(Buffer.from(kp.raw32B64, "base64")).toHaveLength(32);
    expect(raw32B64ToSpkiDerB64(kp.raw32B64)).toBe(kp.spkiB64);

    expect(() => spkiDerB64ToRaw32B64("AAAA")).toThrow();
    expect(() => raw32B64ToSpkiDerB64("AAAA")).toThrow();
  });

  it("enforces distinct 2-of-3 Ed25519 signatures (blocks duplicated single-key bypass) and detects tampering", () => {
    const r1 = makeEd25519Keypair();
    const r2 = makeEd25519Keypair();
    const r3 = makeEd25519Keypair();
    const pubkeys = [r1.raw32B64, r2.raw32B64, r3.raw32B64];
    const subject = makeEd25519Keypair();

    const baseCred: RegistrarCredential = {
      credential_id: "cred-test-001",
      pseudonym_public_key: subject.raw32B64,
      status: "active",
      issued_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 86_400_000).toISOString(),
      registrar_signatures: [],
    };
    const sig1 = signCanonicalObj(r1.privateKey, credentialSignableFields(baseCred));
    const sig2 = signCanonicalObj(r2.privateKey, credentialSignableFields(baseCred));

    // Valid 2-of-3 distinct signatures
    const validCred = { ...baseCred, registrar_signatures: [sig1, sig2] };
    expect(verifyRegistrarCredential(validCred, pubkeys)).toBe(true);
    expect(isCredentialExpired(validCred)).toBe(false);

    // Duplicated single-key signature regression test MUST fail
    const dupCred = { ...baseCred, registrar_signatures: [sig1, sig1] };
    expect(verifyRegistrarCredential(dupCred, pubkeys)).toBe(false);

    // Tampered expiry MUST fail
    const tamperedCred = {
      ...validCred,
      expires_at: new Date(Date.now() + 10 * 86_400_000).toISOString(),
    };
    expect(verifyRegistrarCredential(tamperedCred, pubkeys)).toBe(false);

    // Status update 2-of-3 + duplicate check
    const updateBase = {
      credential_id: "cred-test-001",
      new_status: "revoked" as const,
      updated_at: new Date().toISOString(),
      registrar_signatures: [],
    };
    const uSig1 = signCanonicalObj(r1.privateKey, statusUpdateSignableFields(updateBase));
    const uSig3 = signCanonicalObj(r3.privateKey, statusUpdateSignableFields(updateBase));
    expect(
      verifyRegistrarStatusUpdate({ ...updateBase, registrar_signatures: [uSig1, uSig3] }, pubkeys)
    ).toBe(true);
    expect(
      verifyRegistrarStatusUpdate({ ...updateBase, registrar_signatures: [uSig1, uSig1] }, pubkeys)
    ).toBe(false);
  });

  it("verifies transparency log hash chains and multi-leaf Merkle inclusion proofs", () => {
    const p0 = Buffer.from(canonicalizeBytes({ idx: 0, credential_id: "c0" }));
    const p1 = Buffer.from(canonicalizeBytes({ idx: 1, credential_id: "c1" }));

    const genesis = "0".repeat(64);
    const h0 = computeLogEntryHash(genesis, p0);
    const h1 = computeLogEntryHash(h0, p1);
    const root = merklePair(h0, h1);

    const entry1 = {
      index: 1,
      payload_canonical: p1.toString("base64"),
      prev_hash: h0,
      entry_hash: h1,
    };
    expect(verifyLogEntryHash(entry1)).toBe(true);

    const proof1 = {
      index: 1,
      leaf_hash: h1,
      merkle_root: root,
      audit_path: [{ hash: h0, direction: "left" as const }],
    };
    expect(verifyMerkleInclusionProof(entry1, proof1)).toBe(true);

    // Tampered sibling breaks inclusion proof
    expect(
      verifyMerkleInclusionProof(entry1, {
        ...proof1,
        audit_path: [{ hash: "f".repeat(64), direction: "left" as const }],
      })
    ).toBe(false);
  });

  it("enforces HTTPS on remote Registrar URLs while allowing http://127.0.0.1 and http://localhost", () => {
    expect(normalizeRegistrarUrl("https://registrar.swarmsec.example/")).toBe(
      "https://registrar.swarmsec.example"
    );
    expect(normalizeRegistrarUrl("http://127.0.0.1:8000/")).toBe("http://127.0.0.1:8000");
    expect(normalizeRegistrarUrl("http://localhost:8000")).toBe("http://localhost:8000");
    expect(() => normalizeRegistrarUrl("http://registrar.swarmsec.example")).toThrow(/https:\/\//i);
    expect(() => normalizeRegistrarUrl("")).toThrow();
  });
});

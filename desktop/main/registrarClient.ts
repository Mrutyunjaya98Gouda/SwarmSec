/**
 * Main-Process HTTP/HTTPS client for the centralized SwarmSec Python Registrar.
 *
 * Responsibilities:
 * - Fetch and cache the Registrar's 3 Ed25519 public keys (`GET /pubkeys`).
 * - Register local pseudonym (`POST /register`), verify 2-of-3 signatures, and verify
 *   Merkle inclusion proof (`GET /log/proof/{index}`) before accepting a credential.
 * - Verify peer credentials offline + check revocation status (`GET /credential/{id}`)
 *   using a bounded 60-second TTL cache (matching `src/swarmsec/node/verify.py`).
 */

import {
  CredentialLookupResponseSchema,
  MerkleInclusionProofSchema,
  normalizeRegistrarUrl,
  RegistrarPubkeysResponseSchema,
  RegistrationResponseSchema,
  type LocalRegistrarRecord,
  type PeerRegistrarStatus,
  type RegistrarCredential,
} from "../shared/registrar";
import { createLogger } from "./logger";
import {
  isCredentialExpired,
  raw32B64ToSpkiDerB64,
  spkiDerB64ToRaw32B64,
  verifyMerkleInclusionProof,
  verifyRegistrarCredential,
  verifyRegistrarStatusUpdate,
} from "./registrarCrypto";

const logger = createLogger("RegistrarClient");

export const CREDENTIAL_CACHE_TTL_MS = 60_000;
const REQUEST_TIMEOUT_MS = 10_000;

interface CachedLookup {
  fetchedAtMs: number;
  resolvedStatus: "active" | "revoked" | "expired" | "invalid";
  pseudonymRawPubB64?: string;
}

export class RegistrarClient {
  private readonly pubkeyCache = new Map<string, string[]>(); // normalizedUrl -> 3 raw32B64 keys
  private readonly credentialCache = new Map<string, CachedLookup>(); // `${url}|${credId}` -> lookup

  public clearCaches(): void {
    this.pubkeyCache.clear();
    this.credentialCache.clear();
  }

  public async fetchPubkeys(rawUrl: string, forceRefresh = false): Promise<string[]> {
    const url = normalizeRegistrarUrl(rawUrl);
    if (!forceRefresh) {
      const cached = this.pubkeyCache.get(url);
      if (cached) return cached;
    }

    const res = await fetch(`${url}/pubkeys`, {
      method: "GET",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    if (!res.ok) {
      throw new Error(`Registrar /pubkeys returned HTTP ${res.status}.`);
    }
    const json = (await res.json()) as unknown;
    const parsed = RegistrarPubkeysResponseSchema.parse(json);
    // Validate every key converts cleanly to 44-byte Ed25519 SPKI DER
    for (const k of parsed.public_keys_b64) {
      raw32B64ToSpkiDerB64(k);
    }
    this.pubkeyCache.set(url, parsed.public_keys_b64);
    return parsed.public_keys_b64;
  }

  public async registerOrganization(params: {
    registrarUrl: string;
    orgId: string;
    enrolmentSecret?: string;
    localSpkiPublicKeyB64: string;
  }): Promise<LocalRegistrarRecord> {
    const url = normalizeRegistrarUrl(params.registrarUrl);
    const orgId = params.orgId.trim();
    if (!orgId) {
      throw new Error("Organization ID is required.");
    }

    const localRawPubB64 = spkiDerB64ToRaw32B64(params.localSpkiPublicKeyB64);
    const pubkeys = await this.fetchPubkeys(url, true);

    const res = await fetch(`${url}/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        org_id: orgId,
        pseudonym_public_key: localRawPubB64,
        enrolment_secret: params.enrolmentSecret?.trim() || null,
      }),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });

    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const errBody = (await res.json()) as { detail?: string };
        if (errBody?.detail) detail = errBody.detail;
      } catch {
        // ignore body parse failure
      }
      throw new Error(`Registration rejected by Registrar (${res.status}): ${detail}`);
    }

    const parsed = RegistrationResponseSchema.parse((await res.json()) as unknown);
    const { credential, log_entry: logEntry } = parsed;

    if (credential.pseudonym_public_key !== localRawPubB64) {
      throw new Error("Registrar returned credential for a mismatched pseudonym public key.");
    }
    if (!verifyRegistrarCredential(credential, pubkeys)) {
      throw new Error("Registrar credential failed 2-of-3 Ed25519 signature verification.");
    }
    if (isCredentialExpired(credential)) {
      throw new Error("Registrar returned an already-expired credential.");
    }

    let merkleVerified = false;
    let merkleProof;
    try {
      const proofRes = await fetch(`${url}/log/proof/${logEntry.index}`, {
        method: "GET",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      if (proofRes.ok) {
        merkleProof = MerkleInclusionProofSchema.parse((await proofRes.json()) as unknown);
        merkleVerified = verifyMerkleInclusionProof(logEntry, merkleProof);
      }
    } catch (err) {
      logger.warn("Merkle proof check failed after registration", {
        error: err instanceof Error ? err.message : String(err),
      });
    }

    if (!merkleVerified) {
      throw new Error(
        "Transparency log Merkle inclusion proof verification failed for registered credential."
      );
    }

    return {
      registrarUrl: url,
      credential,
      logEntry,
      merkleProof,
      registrarPubkeysRawB64: pubkeys,
      resolvedStatus: credential.status === "revoked" ? "revoked" : "active",
      merkleVerified,
      keyMatchesLocalIdentity: true,
      lastCheckedAt: new Date().toISOString(),
    };
  }

  public async refreshLocalRecord(
    record: LocalRegistrarRecord,
    localSpkiPublicKeyB64: string
  ): Promise<LocalRegistrarRecord> {
    const url = normalizeRegistrarUrl(record.registrarUrl);
    const pubkeys = await this.fetchPubkeys(url);
    const localRawPubB64 = spkiDerB64ToRaw32B64(localSpkiPublicKeyB64);
    const keyMatches = record.credential.pseudonym_public_key === localRawPubB64;

    const status = await this.lookupRemoteCredentialStatus(
      url,
      record.credential.credential_id,
      pubkeys,
      localRawPubB64,
      true
    );

    const resolvedStatus: LocalRegistrarRecord["resolvedStatus"] =
      status === "revoked"
        ? "revoked"
        : status === "expired" || isCredentialExpired(record.credential)
          ? "expired"
          : status === "verified"
            ? "active"
            : record.resolvedStatus;

    return {
      ...record,
      registrarPubkeysRawB64: pubkeys,
      resolvedStatus,
      keyMatchesLocalIdentity: keyMatches,
      lastCheckedAt: new Date().toISOString(),
    };
  }

  /**
   * Verify a peer's presented 2-of-3 Registrar credential during session admission.
   */
  public async verifyPeerCredential(
    credential: RegistrarCredential,
    expectedPeerSpkiPubB64: string,
    options: { registrarUrl?: string; fallbackPubkeys?: string[]; checkRemoteStatus?: boolean }
  ): Promise<{ status: PeerRegistrarStatus; reason?: string }> {
    let expectedRawPub: string;
    try {
      expectedRawPub = spkiDerB64ToRaw32B64(expectedPeerSpkiPubB64);
    } catch {
      return { status: "invalid", reason: "Peer public key is not valid Ed25519 SPKI DER." };
    }

    if (credential.pseudonym_public_key !== expectedRawPub) {
      return {
        status: "invalid",
        reason: "Credential pseudonym_public_key does not match peer identity key.",
      };
    }

    let pubkeys = options.fallbackPubkeys ?? [];
    let normalizedUrl: string | undefined;
    if (options.registrarUrl?.trim()) {
      normalizedUrl = normalizeRegistrarUrl(options.registrarUrl);
      try {
        pubkeys = await this.fetchPubkeys(normalizedUrl);
      } catch (err) {
        if (pubkeys.length < 2) {
          return {
            status: "invalid",
            reason: `Could not reach Registrar (${normalizedUrl}) to fetch public keys: ${
              err instanceof Error ? err.message : String(err)
            }`,
          };
        }
      }
    }

    if (!verifyRegistrarCredential(credential, pubkeys)) {
      return {
        status: "invalid",
        reason: "Registrar credential failed 2-of-3 Ed25519 signature verification.",
      };
    }

    if (credential.status === "revoked") {
      return { status: "revoked", reason: "Credential issuance status is revoked." };
    }
    if (isCredentialExpired(credential)) {
      return { status: "expired", reason: "Credential has expired." };
    }

    if (options.checkRemoteStatus && normalizedUrl) {
      const remoteStatus = await this.lookupRemoteCredentialStatus(
        normalizedUrl,
        credential.credential_id,
        pubkeys,
        expectedRawPub,
        false
      );
      if (remoteStatus === "revoked") {
        return { status: "revoked", reason: "Credential has been revoked by the Registrar." };
      }
      if (remoteStatus === "expired") {
        return { status: "expired", reason: "Credential has expired." };
      }
      if (remoteStatus === "invalid") {
        return { status: "invalid", reason: "Credential failed Registrar lookup verification." };
      }
    }

    return { status: "verified" };
  }

  /**
   * Verify a message sender's `envelope.registrar_credential_id` against the Registrar (60s TTL cache).
   */
  public async verifyCredentialById(
    credentialId: string,
    expectedSenderSpkiPubB64: string,
    registrarUrl: string
  ): Promise<PeerRegistrarStatus> {
    let expectedRawPub: string;
    try {
      expectedRawPub = spkiDerB64ToRaw32B64(expectedSenderSpkiPubB64);
    } catch {
      return "invalid";
    }

    const url = normalizeRegistrarUrl(registrarUrl);
    let pubkeys: string[];
    try {
      pubkeys = await this.fetchPubkeys(url);
    } catch {
      return "invalid";
    }

    return this.lookupRemoteCredentialStatus(url, credentialId, pubkeys, expectedRawPub, false);
  }

  private async lookupRemoteCredentialStatus(
    normalizedUrl: string,
    credentialId: string,
    pubkeys: string[],
    expectedRawPubB64: string,
    bypassCache: boolean
  ): Promise<PeerRegistrarStatus> {
    const cacheKey = `${normalizedUrl}|${credentialId}`;
    const now = Date.now();
    if (!bypassCache) {
      const cached = this.credentialCache.get(cacheKey);
      if (cached && now - cached.fetchedAtMs < CREDENTIAL_CACHE_TTL_MS) {
        if (cached.pseudonymRawPubB64 && cached.pseudonymRawPubB64 !== expectedRawPubB64) {
          return "invalid";
        }
        return cached.resolvedStatus === "active" ? "verified" : cached.resolvedStatus;
      }
    }

    try {
      const res = await fetch(`${normalizedUrl}/credential/${encodeURIComponent(credentialId)}`, {
        method: "GET",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      if (!res.ok) {
        this.credentialCache.set(cacheKey, {
          fetchedAtMs: now,
          resolvedStatus: "invalid",
        });
        return "invalid";
      }

      const data = CredentialLookupResponseSchema.parse((await res.json()) as unknown);
      if (data.pseudonym_public_key !== expectedRawPubB64) {
        this.credentialCache.set(cacheKey, {
          fetchedAtMs: now,
          resolvedStatus: "invalid",
          pseudonymRawPubB64: data.pseudonym_public_key,
        });
        return "invalid";
      }
      if (!verifyRegistrarCredential(data, pubkeys)) {
        return "invalid";
      }

      let resolved: CachedLookup["resolvedStatus"] = "active";
      if (data.status === "revoked") {
        resolved = "revoked";
      } else if (data.latest_status_update) {
        if (
          data.latest_status_update.credential_id === credentialId &&
          verifyRegistrarStatusUpdate(data.latest_status_update, pubkeys)
        ) {
          if (data.latest_status_update.new_status === "revoked") {
            resolved = "revoked";
          }
        } else {
          return "invalid";
        }
      } else if (data.resolved_status === "revoked") {
        // Require valid signed update when claiming revocation via resolved_status
        return "invalid";
      }

      if (resolved === "active" && isCredentialExpired(data)) {
        resolved = "expired";
      }

      this.credentialCache.set(cacheKey, {
        fetchedAtMs: now,
        resolvedStatus: resolved,
        pseudonymRawPubB64: data.pseudonym_public_key,
      });

      return resolved === "active" ? "verified" : resolved;
    } catch (err) {
      logger.warn("Registrar credential lookup failed", {
        credentialId,
        error: err instanceof Error ? err.message : String(err),
      });
      return "invalid";
    }
  }
}

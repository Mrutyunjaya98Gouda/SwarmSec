import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { canonicalizeBytes } from "@shared/canonicalize";
import { KEYS_ENTRY, type TransparencyLogEntry } from "@shared/registrar";
import { spkiDerB64ToRaw32B64 } from "../../main/registrarCrypto";

type KeyPair = crypto.KeyPairKeyObjectResult;

/** A registrar whose log, keys and answers the test controls. */
export class FakeRegistrar {
  public keys = Array.from({ length: 3 }, () => crypto.generateKeyPairSync("ed25519"));
  public log: TransparencyLogEntry[] = [];
  public status = 200;
  public requests = 0;
  public registrations = 0;
  /** The answer to a registration. */
  public registration: unknown = null;
  public url = "";

  private readonly server = http.createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://registrar");
    if (url.pathname === "/register") {
      this.registrations += 1;
      if (this.registration) {
        res.end(JSON.stringify(this.registration));
        return;
      }
    }
    if (url.pathname !== "/log" || this.status !== 200) {
      res.writeHead(this.status === 200 ? 404 : this.status).end("{}");
      return;
    }
    this.requests += 1;
    const start = Number(url.searchParams.get("start"));
    const limit = Number(url.searchParams.get("limit"));
    res.end(JSON.stringify(this.log.slice(start, start + limit)));
  });

  constructor() {
    this.startAgain();
  }

  public static raw(pair: KeyPair): string {
    const der = pair.publicKey.export({ type: "spki", format: "der" });
    return spkiDerB64ToRaw32B64(der.toString("base64"));
  }

  /** A new log, as if the old one had never existed. */
  public startAgain(): void {
    this.log = [];
    this.append(this.keysEntry(null));
  }

  private keysEntry(previous: string[] | null) {
    return {
      type: KEYS_ENTRY,
      keys: this.keys.map(FakeRegistrar.raw),
      previous_keys: previous,
      changed_at: "2026-01-01T00:00:00Z",
    };
  }

  private append(fields: Record<string, unknown>, signers: KeyPair[] = this.keys.slice(0, 2)): void {
    const signatures = signers.map((k) =>
      crypto.sign(null, canonicalizeBytes(fields), k.privateKey).toString("base64")
    );
    const payload = Buffer.from(canonicalizeBytes({ ...fields, registrar_signatures: signatures }));
    const previous = this.log.at(-1)?.entry_hash ?? "0".repeat(64);
    this.log.push({
      index: this.log.length,
      payload_canonical: payload.toString("base64"),
      prev_hash: previous,
      entry_hash: crypto
        .createHash("sha256")
        .update(Buffer.from(previous, "hex"))
        .update(payload)
        .digest("hex"),
    });
  }

  public issue(id: string, spkiPublicKeyB64: string): void {
    this.append({
      credential_id: id,
      pseudonym_public_key: spkiDerB64ToRaw32B64(spkiPublicKeyB64),
      status: "active",
      issued_at: "2026-01-01T00:00:00Z",
      expires_at: "2099-01-01T00:00:00Z",
    });
  }

  public revoke(id: string, signatures = 2): void {
    this.append(
      { credential_id: id, new_status: "revoked", updated_at: "2026-02-01T00:00:00Z" },
      this.keys.slice(0, signatures)
    );
  }

  public changeKey(index: number): void {
    const previous = this.keys.map(FakeRegistrar.raw);
    const others = this.keys.filter((_, i) => i !== index);
    this.keys = [...this.keys];
    this.keys[index] = crypto.generateKeyPairSync("ed25519");
    this.append(this.keysEntry(previous), others);
  }

  public async start(): Promise<void> {
    await new Promise<void>((resolve) => this.server.listen(0, "127.0.0.1", resolve));
    this.url = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
  }

  public async stop(): Promise<void> {
    this.server.closeAllConnections();
    await new Promise((resolve) => this.server.close(resolve));
  }
}

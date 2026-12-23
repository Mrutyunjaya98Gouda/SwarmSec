/**
 * Durable embedded SQLite persistence via sql.js (WASM SQLite 3).
 *
 * Features:
 * - Versioned schema migrations (`schema_migrations` table).
 * - Separates durable STIX 2.1 Indicators/Sightings/Opinions/settings from transient peers.
 * - Atomic disk persistence (write tmp + rename).
 * - Safe recovery from corrupted local database files (quarantines & re-initializes).
 * - Configurable retention pruning and complete local data wipe.
 */

import fs from "node:fs";
import path from "node:path";
import initSqlJs, { type Database, type SqlJsStatic } from "sql.js";
import type {
  AppSettings,
  DatabaseStatus,
  LinkMode,
  StoredThreatRecord,
} from "../shared/events";
import { derivePeerId } from "../shared/identity";
import {
  countsInRanking,
  type LocalRegistrarRecord,
  type PeerRegistrarStatus,
} from "../shared/registrar";
import type { SignedThreatMessage } from "../shared/reports";
import { DEFAULT_APP_SETTINGS } from "../shared/settings";
import { createLogger } from "./logger";
import type { RegistrarPins } from "./registrarClient";


const logger = createLogger("Database");

let sqlPromise: Promise<SqlJsStatic> | null = null;

function locateWasmFile(file: string): string {
  const packagedResourcesPath = (process as { resourcesPath?: string }).resourcesPath;
  if (packagedResourcesPath) {
    const unpackedCandidate = path.join(
      packagedResourcesPath,
      "app.asar.unpacked",
      "node_modules",
      "sql.js",
      "dist",
      file
    );
    if (fs.existsSync(unpackedCandidate)) {
      return unpackedCandidate;
    }
  }

  if (typeof require === "function") {
    try {
      const resolved = require.resolve(`sql.js/dist/${file}`);
      if (fs.existsSync(resolved)) {
        return resolved;
      }
    } catch {
      // Fall back to filesystem probing below.
    }
  }

  const candidates = [
    path.join(process.cwd(), "node_modules", "sql.js", "dist", file),
    path.resolve(__dirname, "..", "..", "..", "node_modules", "sql.js", "dist", file),
    path.resolve(__dirname, "..", "..", "node_modules", "sql.js", "dist", file),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return file;
}

function loadSqlJs(): Promise<SqlJsStatic> {
  if (!sqlPromise) {
    sqlPromise = initSqlJs({ locateFile: locateWasmFile });
  }
  return sqlPromise;
}

const MIGRATIONS: { version: number; sql: string }[] = [
  {
    version: 1,
    sql: `
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS threat_messages (
        message_id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        sender_peer_id TEXT NOT NULL,
        indicator_key TEXT NOT NULL,
        payload_timestamp TEXT NOT NULL,
        expires_at TEXT,
        received_at TEXT NOT NULL,
        signature_valid INTEGER NOT NULL,
        transport_mode TEXT NOT NULL,
        message_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS app_settings (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS local_sequences (
        peer_id TEXT PRIMARY KEY,
        seq INTEGER NOT NULL
      );
    `,
  },
  {
    version: 2,
    sql: `
      DROP TABLE IF EXISTS threat_messages;

      CREATE TABLE threat_messages (
        message_id TEXT PRIMARY KEY,
        stix_type TEXT NOT NULL,
        stix_id TEXT NOT NULL,
        sender_cred_id TEXT NOT NULL,
        target_ref TEXT NOT NULL,
        payload_timestamp TEXT NOT NULL,
        valid_until TEXT,
        received_at TEXT NOT NULL,
        signature_valid INTEGER NOT NULL,
        transport_mode TEXT NOT NULL,
        message_json TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_threat_messages_target
        ON threat_messages (target_ref);

      CREATE INDEX IF NOT EXISTS idx_threat_messages_received
        ON threat_messages (received_at);
    `,
  },
  {
    version: 3,
    sql: `
      ALTER TABLE threat_messages ADD COLUMN registrar_status TEXT NOT NULL DEFAULT 'unregistered';

      CREATE TABLE IF NOT EXISTS registrar_credentials (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        registrar_url TEXT NOT NULL,
        credential_id TEXT NOT NULL,
        pseudonym_public_key TEXT NOT NULL,
        record_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `,
  },
  {
    // Up to 0.3 the app came with a relay whose operator nobody has confirmed. Saving any setting
    // stored it as if the user had chosen it.
    version: 4,
    sql: `
      UPDATE app_settings SET value_json = json_set(value_json,
        '$.internetRelayUrl', '', '$.defaultTransport', 'lan', '$.enableStun', json('false'))
      WHERE key = 'app'
        AND json_extract(value_json, '$.internetRelayUrl') = 'wss://swarmsec.onrender.com';
    `,
  },
  {
    // Refused messages are no longer stored. Peers send the ones again that were refused only
    // because the registrar was unreachable.
    version: 5,
    sql: `
      DELETE FROM threat_messages WHERE signature_valid = 0;
      CREATE INDEX idx_threat_messages_sender ON threat_messages (sender_cred_id);
      CREATE TABLE revoked_credentials (credential_id TEXT PRIMARY KEY);
      CREATE TABLE registrar_pins (registrar_url TEXT PRIMARY KEY, keys_json TEXT NOT NULL);
    `,
  },
];

const NEWEST_VERSION = Math.max(...MIGRATIONS.map((m) => m.version));

function extractTargetRef(message: SignedThreatMessage): string {
  const p = message.payload;
  if (p.type === "indicator") return p.pattern;
  if (p.type === "sighting") return p.sighting_of_ref;
  return p.object_refs[0] ?? p.id;
}

/** Limits against a member that floods the others. Both are far above normal use. */
export const MAX_STORED_MESSAGES = 20_000;
export const MAX_STORED_PER_SENDER = 2_000;
/** Received messages are written together. After a crash the peers send the last ones again. */
const WRITE_DELAY_MS = 500;

export class SwarmSecDatabase {
  private writeTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly dbPath: string;
  private db!: Database;
  private recoveredFromCorruption = false;

  private constructor(dbPath: string) {
    this.dbPath = dbPath;
  }

  public static async open(dataDir: string): Promise<SwarmSecDatabase> {
    fs.mkdirSync(dataDir, { recursive: true });
    const dbPath = path.join(dataDir, "swarmsec.sqlite");
    const instance = new SwarmSecDatabase(dbPath);
    await instance.initialize();
    return instance;
  }

  private async initialize(): Promise<void> {
    const SQL = await loadSqlJs();

    if (fs.existsSync(this.dbPath)) {
      try {
        const bytes = fs.readFileSync(this.dbPath);
        const loaded = new SQL.Database(bytes);
        const check = loaded.exec("PRAGMA integrity_check;");
        const status = check[0]?.values?.[0]?.[0];
        if (status !== "ok") {
          throw new Error(`SQLite integrity_check failed: ${String(status)}`);
        }
        this.db = loaded;
      } catch {
        this.recoveredFromCorruption = true;
        // If this fails, the app must stop: the next save would overwrite what may be recoverable.
        fs.renameSync(this.dbPath, `${this.dbPath}.corrupt.${Date.now()}`);
        this.db = new SQL.Database();
      }
    } else {
      this.db = new SQL.Database();
    }

    this.runMigrations();
    this.pruneExpired();
    this.persist();
  }

  private runMigrations(): void {
    this.db.run(
      "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);"
    );
    const res = this.db.exec("SELECT MAX(version) FROM schema_migrations;");
    const current = Number(res[0]?.values?.[0]?.[0] ?? 0);
    if (current > NEWEST_VERSION) {
      throw new Error(
        `A newer version of SwarmSec wrote ${this.dbPath}. Install that version again, or put back the copy that it made of the old file.`
      );
    }
    if (current > 0 && current < NEWEST_VERSION) {
      // The way back: an older app can use this copy, but not the file after the update.
      fs.copyFileSync(this.dbPath, `${this.dbPath}.v${current}.bak`);
    }

    for (const mig of MIGRATIONS) {
      if (mig.version > current) {
        this.db.run("BEGIN TRANSACTION;");
        try {
          this.db.run(mig.sql);
          this.db.run(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?);",
            [mig.version, new Date().toISOString()]
          );
          this.db.run("COMMIT;");
        } catch (err) {
          this.db.run("ROLLBACK;");
          throw err;
        }
      }
    }
  }

  private persist(): void {
    if (this.writeTimer) clearTimeout(this.writeTimer);
    this.writeTimer = null;
    const data = this.db.export();
    const tmp = `${this.dbPath}.tmp`;
    const file = fs.openSync(tmp, "w", 0o600);
    try {
      fs.writeFileSync(file, Buffer.from(data));
      fs.fsyncSync(file); // Otherwise a power cut after the rename can leave an empty file.
    } finally {
      fs.closeSync(file);
    }
    fs.renameSync(tmp, this.dbPath);
  }

  private persistSoon(): void {
    this.writeTimer ??= setTimeout(() => {
      try {
        this.persist();
      } catch (error) {
        logger.error("Could not save received messages", { error: String(error) });
        this.persistSoon();
      }
    }, WRITE_DELAY_MS);
  }

  public nextSequenceNumber(credId: string): number {
    const stmt = this.db.prepare("SELECT seq FROM local_sequences WHERE peer_id = ?;");
    stmt.bind([credId]);
    let current = 0;
    if (stmt.step()) {
      current = Number(stmt.get()[0] ?? 0);
    }
    stmt.free();

    const next = current + 1;
    this.db.run(
      "INSERT OR REPLACE INTO local_sequences (peer_id, seq) VALUES (?, ?);",
      [credId, next]
    );
    // The message that uses the number is saved, and this with it, before anybody can send it.
    return next;
  }

  /** Stores a message that `verifyMessage` accepted. The first copy of a message stays. */
  public saveMessage(
    message: SignedThreatMessage,
    transportMode: LinkMode | "local" | "simulation",
    registrarStatus: PeerRegistrarStatus = "unregistered"
  ): void {
    this.db.run(
      `INSERT INTO threat_messages (
        message_id, stix_type, stix_id, sender_cred_id, target_ref,
        payload_timestamp, valid_until, received_at,
        signature_valid, transport_mode, registrar_status, message_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
      ON CONFLICT (message_id) DO UPDATE SET registrar_status = excluded.registrar_status
      WHERE threat_messages.registrar_status = 'unchecked';`,
      [
        message.envelope.message_id,
        message.payload.type,
        message.payload.id,
        message.envelope.credential_id,
        extractTargetRef(message),
        message.payload.created,
        message.payload.type === "indicator" ? (message.payload.valid_until ?? null) : null,
        new Date().toISOString(),
        transportMode,
        registrarStatus,
        JSON.stringify(message),
      ]
    );
    if (transportMode === "local") this.persist();
    else this.persistSoon();
  }

  /** Why this message can't be stored, or null. Our own messages are always stored. */
  public refusal(message: SignedThreatMessage, nowMs = Date.now()): string | null {
    const { envelope, payload } = message;
    // Without this, peers would keep handing around what everybody has deleted.
    const cutoff = nowMs - this.getSettings().retentionDays * 86_400_000;
    if (Date.parse(envelope.timestamp) < cutoff) return "The message is older than we keep messages.";
    if (payload.type === "indicator" && Date.parse(payload.valid_until ?? "") < cutoff) {
      return "The report has expired.";
    }
    const [total, fromSender] = this.db.exec(
      `SELECT (SELECT COUNT(*) FROM threat_messages),
              (SELECT COUNT(*) FROM threat_messages WHERE sender_cred_id = ?);`,
      [envelope.credential_id]
    )[0].values[0] as number[];
    if (total >= MAX_STORED_MESSAGES) return "The store is full.";
    if (fromSender >= MAX_STORED_PER_SENDER) return "The sender has too many messages.";
    return null;
  }

  public listMessages(): StoredThreatRecord[] {
    const { requireRegistrarCredential } = this.getSettings();
    // Revoking a credential also removes what its holder sent without naming the credential.
    const revokedSenders = new Set(
      this.db
        .exec(
          `SELECT DISTINCT sender_cred_id FROM threat_messages
           WHERE registrar_status = 'revoked' OR (registrar_status IN ('verified', 'expired') AND
             json_extract(message_json, '$.envelope.registrar_credential_id') IN
               (SELECT credential_id FROM revoked_credentials));`
        )[0]
        ?.values.map((row) => String(row[0]))
    );
    const out: StoredThreatRecord[] = [];
    const stmt = this.db.prepare(
      `SELECT message_json, received_at, transport_mode, registrar_status, sender_cred_id
       FROM threat_messages
       ORDER BY payload_timestamp ASC;`
    );
    while (stmt.step()) {
      const row = stmt.get();
      try {
        const message = JSON.parse(String(row[0])) as SignedThreatMessage;
        // Version 1 had shorter sender IDs. Without this, an organization counts twice after the update.
        if ((message.envelope.schema_version as number) === 1) {
          message.envelope.credential_id = derivePeerId(message.envelope.sender_public_key_b64);
        }
        const registrarStatus = revokedSenders.has(String(row[4]))
          ? "revoked"
          : (String(row[3]) as PeerRegistrarStatus);
        out.push({
          message,
          counts: countsInRanking(registrarStatus, requireRegistrarCredential),
          receivedAt: String(row[1]),
          transportMode: String(row[2]) as StoredThreatRecord["transportMode"],
          registrarStatus,
        });
      } catch {
        // skip malformed row defensively
      }
    }
    stmt.free();
    return out;
  }

  /** Replaces the list of revoked credentials. Returns whether anything changed. */
  public setRevokedCredentials(ids: string[]): boolean {
    const known = this.db.exec("SELECT credential_id FROM revoked_credentials;")[0]?.values ?? [];
    const before = new Set(known.map((row) => String(row[0])));
    // Revoking is final. A registrar that forgets a revocation does not bring the sender back.
    const added = ids.filter((id) => !before.has(id));
    for (const id of added) {
      this.db.run("INSERT OR IGNORE INTO revoked_credentials (credential_id) VALUES (?);", [id]);
    }
    if (added.length > 0) this.persist();
    return added.length > 0;
  }

  /** Credentials that could not be checked when their messages arrived. */
  public listUncheckedCredentials(): { credentialId: string; publicKeyB64: string }[] {
    const rows = this.db.exec(
      `SELECT DISTINCT json_extract(message_json, '$.envelope.registrar_credential_id'),
              json_extract(message_json, '$.envelope.sender_public_key_b64')
       FROM threat_messages WHERE registrar_status = 'unchecked' LIMIT 100;`
    );
    return (rows[0]?.values ?? []).map((row) => ({
      credentialId: String(row[0]),
      publicKeyB64: String(row[1]),
    }));
  }

  public resolveUncheckedCredential(
    credential: { credentialId: string; publicKeyB64: string },
    status: PeerRegistrarStatus
  ): void {
    this.db.run(
      `UPDATE threat_messages SET registrar_status = ? WHERE registrar_status = 'unchecked'
         AND json_extract(message_json, '$.envelope.registrar_credential_id') = ?
         AND json_extract(message_json, '$.envelope.sender_public_key_b64') = ?;`,
      [status, credential.credentialId, credential.publicKeyB64]
    );
    this.persist();
  }

  public readonly registrarPins: RegistrarPins = {
    get: (url) => {
      const rows = this.db.exec("SELECT keys_json FROM registrar_pins WHERE registrar_url = ?;", [
        url,
      ]);
      const value = rows[0]?.values[0]?.[0];
      return value === undefined ? null : (JSON.parse(String(value)) as string[]);
    },
    set: (url, keys) => {
      this.db.run("INSERT OR REPLACE INTO registrar_pins (registrar_url, keys_json) VALUES (?, ?);", [
        url,
        JSON.stringify(keys),
      ]);
      this.persist();
    },
  };

  public getRegistrarRecord(): LocalRegistrarRecord | null {
    const stmt = this.db.prepare(
      "SELECT record_json FROM registrar_credentials WHERE id = 1;"
    );
    let record: LocalRegistrarRecord | null = null;
    if (stmt.step()) {
      try {
        record = JSON.parse(String(stmt.get()[0])) as LocalRegistrarRecord;
      } catch {
        record = null;
      }
    }
    stmt.free();
    return record;
  }

  public saveRegistrarRecord(record: LocalRegistrarRecord): void {
    this.db.run(
      `INSERT OR REPLACE INTO registrar_credentials (
        id, registrar_url, credential_id, pseudonym_public_key, record_json, updated_at
      ) VALUES (1, ?, ?, ?, ?, ?);`,
      [
        record.registrarUrl,
        record.credential.credential_id,
        record.credential.pseudonym_public_key,
        JSON.stringify(record),
        record.lastCheckedAt,
      ]
    );
    this.persist();
  }

  public clearRegistrarRecord(): void {
    this.db.run("DELETE FROM registrar_credentials;");
    this.db.run("DELETE FROM registrar_pins;");
    this.persist();
  }

  public getSettings(): AppSettings {
    const stmt = this.db.prepare("SELECT value_json FROM app_settings WHERE key = 'app';");
    let merged: AppSettings = {
      ...structuredClone(DEFAULT_APP_SETTINGS),
      internetRelayUrl: process.env.SWARMSEC_RELAY_URL ?? DEFAULT_APP_SETTINGS.internetRelayUrl,
      registrarUrl: process.env.SWARMSEC_REGISTRAR_URL ?? DEFAULT_APP_SETTINGS.registrarUrl,
    };
    if (stmt.step()) {
      try {
        const parsed = JSON.parse(String(stmt.get()[0])) as Partial<AppSettings>;
        merged = {
          ...merged,
          ...parsed,
          thresholds: {
            ...merged.thresholds,
            ...(parsed.thresholds ?? {}),
          },
          iceServers: Array.isArray(parsed.iceServers)
            ? parsed.iceServers.map((s) => ({ ...s }))
            : merged.iceServers,
        };
      } catch {
        // fallback to defaults
      }
    }
    stmt.free();
    return merged;
  }

  public updateSettings(patch: Partial<AppSettings>): AppSettings {
    const current = this.getSettings();
    const next: AppSettings = {
      ...current,
      ...patch,
      thresholds: {
        ...current.thresholds,
        ...(patch.thresholds ?? {}),
      },
      iceServers: Array.isArray(patch.iceServers)
        ? patch.iceServers.map((s) => ({ ...s }))
        : current.iceServers,
    };
    this.db.run("INSERT OR REPLACE INTO app_settings (key, value_json) VALUES ('app', ?);", [
      JSON.stringify(next),
    ]);
    this.persist();
    return next;
  }

  public pruneExpired(nowMs = Date.now()): number {
    const settings = this.getSettings();
    const cutoffIso = new Date(nowMs - settings.retentionDays * 86400 * 1000).toISOString();
    const statusBefore = this.getStatus();
    const before = statusBefore.reportCount + statusBefore.sightingCount + statusBefore.opinionCount;
    this.db.run(
      `DELETE FROM threat_messages
       WHERE received_at < ?
          OR (valid_until IS NOT NULL AND valid_until < ?);`,
      [cutoffIso, cutoffIso]
    );
    const statusAfter = this.getStatus();
    const after = statusAfter.reportCount + statusAfter.sightingCount + statusAfter.opinionCount;
    if (after !== before) {
      this.persist();
    }
    return before - after;
  }

  public wipeAllData(): DatabaseStatus {
    this.db.run("DELETE FROM threat_messages;");
    this.db.run("DELETE FROM local_sequences;");
    this.db.run("DELETE FROM registrar_credentials;");
    this.db.run("DELETE FROM registrar_pins;");
    this.db.run("DELETE FROM revoked_credentials;");
    this.persist();
    return this.getStatus();
  }

  public getStatus(): DatabaseStatus {
    const counts = this.db.exec(
      "SELECT stix_type, COUNT(*) FROM threat_messages GROUP BY stix_type;"
    );
    let reportCount = 0;
    let sightingCount = 0;
    let opinionCount = 0;
    for (const row of counts[0]?.values ?? []) {
      if (row[0] === "indicator") reportCount = Number(row[1]);
      if (row[0] === "sighting") sightingCount = Number(row[1]);
      if (row[0] === "opinion") opinionCount = Number(row[1]);
    }
    return {
      dbPath: this.dbPath,
      schemaVersion: NEWEST_VERSION,
      reportCount,
      sightingCount,
      opinionCount,
      recoveredFromCorruption: this.recoveredFromCorruption,
    };
  }

  public close(): void {
    try {
      this.persist();
      this.db.close();
    } catch {
      // ignore on shutdown
    }
  }
}

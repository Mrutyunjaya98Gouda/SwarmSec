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
import type { LocalRegistrarRecord, PeerRegistrarStatus } from "../shared/registrar";
import type { SignedThreatMessage } from "../shared/reports";
import { DEFAULT_APP_SETTINGS } from "../shared/settings";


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
];

function extractTargetRef(message: SignedThreatMessage): string {
  const p = message.payload;
  if (p.type === "indicator") return p.pattern;
  if (p.type === "sighting") return p.sighting_of_ref;
  return p.object_refs[0] ?? p.id;
}

export class SwarmSecDatabase {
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
    const newest = MIGRATIONS[MIGRATIONS.length - 1].version;
    if (current > newest) {
      throw new Error(
        `A newer version of SwarmSec wrote ${this.dbPath}. Install that version again, or put back the copy that it made of the old file.`
      );
    }
    if (current > 0 && current < newest) {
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
    const data = this.db.export();
    const tmp = `${this.dbPath}.tmp`;
    fs.writeFileSync(tmp, Buffer.from(data), { mode: 0o600 });
    fs.renameSync(tmp, this.dbPath);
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
    this.persist();
    return next;
  }

  public saveMessage(
    message: SignedThreatMessage,
    signatureValid: boolean,
    transportMode: LinkMode | "local" | "simulation",
    registrarStatus: PeerRegistrarStatus = "unregistered"
  ): StoredThreatRecord {
    const receivedAt = new Date().toISOString();
    const targetRef = extractTargetRef(message);
    const validUntil = message.payload.type === "indicator" ? message.payload.valid_until ?? null : null;

    // The first valid copy wins. A forged copy that arrived earlier must not block the real one.
    this.db.run(
      `INSERT INTO threat_messages (
        message_id, stix_type, stix_id, sender_cred_id, target_ref,
        payload_timestamp, valid_until, received_at,
        signature_valid, transport_mode, registrar_status, message_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT (message_id) DO UPDATE SET
        stix_type = excluded.stix_type, stix_id = excluded.stix_id,
        sender_cred_id = excluded.sender_cred_id, target_ref = excluded.target_ref,
        payload_timestamp = excluded.payload_timestamp, valid_until = excluded.valid_until,
        received_at = excluded.received_at, signature_valid = excluded.signature_valid,
        transport_mode = excluded.transport_mode, registrar_status = excluded.registrar_status,
        message_json = excluded.message_json
      WHERE threat_messages.signature_valid = 0 AND excluded.signature_valid = 1;`,
      [
        message.envelope.message_id,
        message.payload.type,
        message.payload.id,
        message.envelope.credential_id,
        targetRef,
        message.payload.created,
        validUntil,
        receivedAt,
        signatureValid ? 1 : 0,
        transportMode,
        registrarStatus,
        JSON.stringify(message),
      ]
    );
    this.persist();

    return {
      message,
      signatureValid,
      receivedAt,
      transportMode,
      registrarStatus,
    };
  }

  public listMessages(): StoredThreatRecord[] {
    const out: StoredThreatRecord[] = [];
    const stmt = this.db.prepare(
      `SELECT message_json, signature_valid, received_at, transport_mode, registrar_status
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
        out.push({
          message,
          signatureValid: Number(row[1]) === 1,
          receivedAt: String(row[2]),
          transportMode: String(row[3]) as StoredThreatRecord["transportMode"],
          registrarStatus: (String(row[4] ?? "unregistered") as PeerRegistrarStatus),
        });
      } catch {
        // skip malformed row defensively
      }
    }
    stmt.free();
    return out;
  }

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
      schemaVersion: MIGRATIONS[MIGRATIONS.length - 1].version,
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

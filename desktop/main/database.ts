/**
 * Durable embedded SQLite persistence via sql.js (WASM SQLite 3).
 *
 * Features:
 * - Versioned schema migrations (`schema_migrations` table).
 * - Separates durable CTI reports/opinions/settings from transient session peers.
 * - Atomic disk persistence (write tmp + rename).
 * - Safe recovery from corrupted local database files (quarantines & re-initializes).
 * - Configurable retention pruning and complete local data wipe.
 */

import fs from "node:fs";
import path from "node:path";
import initSqlJs, { type Database, type SqlJsStatic } from "sql.js";
import type { AppSettings, DatabaseStatus, LinkMode, StoredThreatRecord } from "../shared/events";
import type { SignedThreatMessage } from "../shared/reports";
import { DEFAULT_TRUST_THRESHOLDS } from "../shared/trust";

const CURRENT_SCHEMA_VERSION = 1;

export const DEFAULT_APP_SETTINGS: AppSettings = {
  defaultPort: 9443,
  inviteTtlMinutes: 30,
  retentionDays: 30,
  thresholds: { ...DEFAULT_TRUST_THRESHOLDS },
};

let sqlPromise: Promise<SqlJsStatic> | null = null;

function locateWasmFile(file: string): string {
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

      CREATE INDEX IF NOT EXISTS idx_threat_messages_indicator
        ON threat_messages (indicator_key);

      CREATE INDEX IF NOT EXISTS idx_threat_messages_received
        ON threat_messages (received_at);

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
];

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
        // Verify SQLite integrity
        const check = loaded.exec("PRAGMA integrity_check;");
        const status = check[0]?.values?.[0]?.[0];
        if (status !== "ok") {
          throw new Error(`SQLite integrity_check failed: ${String(status)}`);
        }
        this.db = loaded;
      } catch {
        // Quarantine corrupted DB and start clean
        this.recoveredFromCorruption = true;
        const backupPath = `${this.dbPath}.corrupt.${Date.now()}`;
        try {
          fs.renameSync(this.dbPath, backupPath);
        } catch {
          // ignore
        }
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

  public nextSequenceNumber(peerId: string): number {
    const stmt = this.db.prepare("SELECT seq FROM local_sequences WHERE peer_id = ?;");
    stmt.bind([peerId]);
    let current = 0;
    if (stmt.step()) {
      current = Number(stmt.get()[0] ?? 0);
    }
    stmt.free();

    const next = current + 1;
    this.db.run(
      "INSERT OR REPLACE INTO local_sequences (peer_id, seq) VALUES (?, ?);",
      [peerId, next]
    );
    this.persist();
    return next;
  }

  public saveMessage(
    message: SignedThreatMessage,
    signatureValid: boolean,
    transportMode: LinkMode | "local" | "simulation"
  ): StoredThreatRecord {
    const receivedAt = new Date().toISOString();
    const indKey =
      message.payload.kind === "indicator"
        ? `${message.payload.indicatorType}:${message.payload.indicatorValue}`
        : message.payload.targetIndicatorKey;
    const expiresAt = message.payload.kind === "indicator" ? message.payload.expiresAt : null;

    this.db.run(
      `INSERT OR IGNORE INTO threat_messages (
        message_id, kind, sender_peer_id, indicator_key,
        payload_timestamp, expires_at, received_at,
        signature_valid, transport_mode, message_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);`,
      [
        message.envelope.messageId,
        message.payload.kind,
        message.envelope.senderPeerId,
        indKey,
        message.payload.timestamp,
        expiresAt,
        receivedAt,
        signatureValid ? 1 : 0,
        transportMode,
        JSON.stringify(message),
      ]
    );
    this.persist();

    return {
      message,
      signatureValid,
      receivedAt,
      transportMode,
    };
  }

  public listMessages(): StoredThreatRecord[] {
    const out: StoredThreatRecord[] = [];
    const stmt = this.db.prepare(
      `SELECT message_json, signature_valid, received_at, transport_mode
       FROM threat_messages
       ORDER BY payload_timestamp ASC;`
    );
    while (stmt.step()) {
      const row = stmt.get();
      try {
        out.push({
          message: JSON.parse(String(row[0])) as SignedThreatMessage,
          signatureValid: Number(row[1]) === 1,
          receivedAt: String(row[2]),
          transportMode: String(row[3]) as StoredThreatRecord["transportMode"],
        });
      } catch {
        // skip malformed row defensively
      }
    }
    stmt.free();
    return out;
  }

  public getSettings(): AppSettings {
    const stmt = this.db.prepare("SELECT value_json FROM app_settings WHERE key = 'app';");
    let merged: AppSettings = {
      ...DEFAULT_APP_SETTINGS,
      thresholds: { ...DEFAULT_APP_SETTINGS.thresholds },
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
    const before = this.getStatus().reportCount + this.getStatus().opinionCount;
    this.db.run(
      `DELETE FROM threat_messages
       WHERE received_at < ?
          OR (expires_at IS NOT NULL AND expires_at < ?);`,
      [cutoffIso, cutoffIso]
    );
    const after = this.getStatus().reportCount + this.getStatus().opinionCount;
    if (after !== before) {
      this.persist();
    }
    return before - after;
  }

  public wipeAllData(): DatabaseStatus {
    this.db.run("DELETE FROM threat_messages;");
    this.db.run("DELETE FROM local_sequences;");
    this.persist();
    return this.getStatus();
  }

  public getStatus(): DatabaseStatus {
    const counts = this.db.exec(
      "SELECT kind, COUNT(*) FROM threat_messages GROUP BY kind;"
    );
    let reportCount = 0;
    let opinionCount = 0;
    for (const row of counts[0]?.values ?? []) {
      if (row[0] === "indicator") reportCount = Number(row[1]);
      if (row[0] === "opinion") opinionCount = Number(row[1]);
    }
    return {
      dbPath: this.dbPath,
      schemaVersion: CURRENT_SCHEMA_VERSION,
      reportCount,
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

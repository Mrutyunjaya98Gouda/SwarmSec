import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { buildSync } from "esbuild";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { SwarmSecDatabase } from "../main/database";
import { computeAllIndicatorTrust } from "@shared/trust";

interface WorkerEvent {
  event: string;
  [key: string]: unknown;
}

class PeerProcess {
  readonly proc: ChildProcess;
  readonly dataDir: string;
  readonly events: WorkerEvent[] = [];
  stderrText = "";
  private nextId = 1;
  private pending = new Map<
    number,
    { resolve: (val: unknown) => void; reject: (err: Error) => void }
  >();
  private eventWaiters: Array<(ev: WorkerEvent) => void> = [];

  constructor(bundlePath: string, dataDir: string) {
    this.dataDir = dataDir;
    this.proc = spawn(process.execPath, [bundlePath], {
      stdio: ["pipe", "pipe", "pipe"],
      env: {
        ...process.env,
        SWARMSEC_WORKER_DATA_DIR: dataDir,
        NODE_PATH: path.resolve(process.cwd(), "node_modules"),
      },
    });
    this.proc.stderr?.on("data", (chunk: Buffer) => {
      this.stderrText += chunk.toString();
    });

    const rl = readline.createInterface({ input: this.proc.stdout!, crlfDelay: Infinity });
    rl.on("line", (line) => {
      if (!line.trim()) return;
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(line) as Record<string, unknown>;
      } catch {
        return;
      }
      if (typeof msg.id === "number") {
        const entry = this.pending.get(msg.id);
        if (entry) {
          this.pending.delete(msg.id);
          if (msg.ok) {
            entry.resolve(msg.result);
          } else {
            entry.reject(new Error(String(msg.error ?? "Worker error")));
          }
        }
      } else if (typeof msg.event === "string") {
        const ev = msg as WorkerEvent;
        this.events.push(ev);
        for (const waiter of [...this.eventWaiters]) {
          waiter(ev);
        }
      }
    });
  }

  waitForEvent(
    predicate: (ev: WorkerEvent) => boolean,
    timeoutMs = 5000
  ): Promise<WorkerEvent> {
    const existing = this.events.find(predicate);
    if (existing) return Promise.resolve(existing);

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.eventWaiters = this.eventWaiters.filter((w) => w !== onEvent);
        reject(
          new Error(
            `Timed out waiting for worker event after ${timeoutMs}ms. stderr: ${this.stderrText.slice(0, 500)}`
          )
        );
      }, timeoutMs);

      const onEvent = (ev: WorkerEvent) => {
        if (predicate(ev)) {
          clearTimeout(timer);
          this.eventWaiters = this.eventWaiters.filter((w) => w !== onEvent);
          resolve(ev);
        }
      };
      this.eventWaiters.push(onEvent);
    });
  }

  call<T = unknown>(cmd: string, args?: Record<string, unknown>): Promise<T> {
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, {
        resolve: resolve as (val: unknown) => void,
        reject,
      });
      this.proc.stdin!.write(`${JSON.stringify({ id, cmd, args })}\n`);
    });
  }

  async close(): Promise<void> {
    if (this.proc.exitCode !== null || this.proc.killed) return;
    try {
      await Promise.race([
        this.call("exit"),
        new Promise((r) => setTimeout(r, 1000)),
      ]);
    } catch {
      // fall through to kill
    }
    if (this.proc.exitCode === null && !this.proc.killed) {
      this.proc.kill("SIGKILL");
    }
  }
}

describe("Multi-process LAN session & durable corroboration integration", () => {
  let bundleDir = "";
  let bundlePath = "";
  const tempDirs: string[] = [];
  const workers: PeerProcess[] = [];

  beforeAll(() => {
    bundleDir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-worker-bundle-"));
    bundlePath = path.join(bundleDir, "lanPeerWorker.cjs");
    buildSync({
      entryPoints: [path.resolve(__dirname, "helpers", "lanPeerWorker.ts")],
      bundle: true,
      platform: "node",
      format: "cjs",
      outfile: bundlePath,
      external: ["sql.js"],
    });
  });

  afterEach(async () => {
    for (const w of workers) {
      await w.close();
    }
    workers.length = 0;
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
    tempDirs.length = 0;
  });

  afterAll(() => {
    if (bundleDir) {
      fs.rmSync(bundleDir, { recursive: true, force: true });
    }
  });

  const spawnPeer = async (): Promise<PeerProcess> => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-peer-proc-"));
    tempDirs.push(dir);
    const worker = new PeerProcess(bundlePath, dir);
    workers.push(worker);
    await worker.waitForEvent((e) => e.event === "ready");
    return worker;
  };

  it(
    "runs 3 separate OS processes with isolated keystores & SQLite DBs across join, signed CTI sharing, corroboration, leave, and host shutdown",
    async () => {
      const hostProc = await spawnPeer();
      const peerA = await spawnPeer();
      const peerB = await spawnPeer();

      const hostId = (await hostProc.call<{ peerId: string }>("whoami")).peerId;
      const peerAId = (await peerA.call<{ peerId: string }>("whoami")).peerId;
      const peerBId = (await peerB.call<{ peerId: string }>("whoami")).peerId;

      // Each OS process has its own unique pseudonymous Ed25519 peer ID
      expect(new Set([hostId, peerAId, peerBId]).size).toBe(3);

      // 1. Host starts real WebSocket signaling server
      const hostInfo = await hostProc.call<{ port: number; inviteCode: string }>("start_host");
      const address = `127.0.0.1:${hostInfo.port}`;

      // 2. Peer A joins with valid invite
      await peerA.call("join", { address, inviteCode: hostInfo.inviteCode });
      await hostProc.waitForEvent((e) => e.event === "peer_joined" && e.peerId === peerAId);

      // 3. Peer B rejects bad invite, then joins with valid invite
      await expect(
        peerB.call("join", { address, inviteCode: "SWARM-0000-0000-0000-0000" })
      ).rejects.toThrow(/INVALID_INVITE/);

      await peerB.call("join", { address, inviteCode: hostInfo.inviteCode });
      await hostProc.waitForEvent((e) => e.event === "peer_joined" && e.peerId === peerBId);
      await peerA.waitForEvent((e) => e.event === "peer_joined" && e.peerId === peerBId);

      // 4. Peer A broadcasts a signed RFC 8785 STIX-aligned threat report
      const sentReport = await peerA.call<{
        reportId: string;
        indicatorKey: string;
        messageId: string;
      }>("send_indicator", { value: "c2-node.example" });

      await hostProc.waitForEvent(
        (e) =>
          e.event === "threat_received" &&
          e.messageId === sentReport.messageId &&
          e.verified === true
      );
      await peerB.waitForEvent(
        (e) =>
          e.event === "threat_received" &&
          e.messageId === sentReport.messageId &&
          e.verified === true
      );

      // Single-source report must be UNCONFIRMED with score 0 on Host
      const beforeCorroboration = await hostProc.call<{
        count: number;
        summaries: Array<{ localCorroborationScore: number; rankingTier: string }>;
      }>("trust_summaries");
      expect(beforeCorroboration.count).toBe(1);
      expect(beforeCorroboration.summaries[0].localCorroborationScore).toBe(0);
      expect(beforeCorroboration.summaries[0].rankingTier).toBe("UNCONFIRMED");

      // 5. Peer B submits a signed strongly-agree opinion AND independent report on same indicator
      await peerB.call("send_opinion", {
        targetReportId: sentReport.reportId,
        targetIndicatorKey: sentReport.indicatorKey,
      });
      const secondReport = await peerB.call<{
        reportId: string;
        indicatorKey: string;
        messageId: string;
      }>("send_indicator", { value: "c2-node.example" });

      await hostProc.waitForEvent(
        (e) =>
          e.event === "threat_received" &&
          e.messageId === secondReport.messageId &&
          e.verified === true
      );

      // Host's deterministic local corroboration score must increase with 2 independent sources
      const afterCorroboration = await hostProc.call<{
        count: number;
        summaries: Array<{
          localCorroborationScore: number;
          independentSources: number;
          rankingTier: string;
        }>;
      }>("trust_summaries");
      expect(afterCorroboration.count).toBe(3);
      expect(afterCorroboration.summaries[0].independentSources).toBe(2);
      // Domain entropy weight = 0.7 for the 2nd independent source; same-peer opinion is
      // deduplicated so Peer B cannot double-count its own weight.
      expect(afterCorroboration.summaries[0].localCorroborationScore).toBeGreaterThanOrEqual(0.7);

      // 6. Peer B leaves -> Host and Peer A observe peer_left
      await peerB.call("disconnect");
      await hostProc.waitForEvent((e) => e.event === "peer_left" && e.peerId === peerBId);
      await peerA.waitForEvent((e) => e.event === "peer_left" && e.peerId === peerBId);

      // 7. Host shuts down -> Peer A observes host_shutdown
      await hostProc.call("stop_host");
      await peerA.waitForEvent((e) => e.event === "host_shutdown");

      // 8. Re-open Host's SQLite database directly from disk to verify durable persistence
      const hostDataDir = hostProc.dataDir;
      await hostProc.close();
      const reopened = await SwarmSecDatabase.open(hostDataDir);
      const persisted = reopened.listMessages();
      expect(persisted).toHaveLength(3);
      const persistedTrust = computeAllIndicatorTrust(
        persisted.map((r) => ({ message: r.message, signatureValid: r.signatureValid }))
      );
      expect(persistedTrust[0].independentSources).toBe(2);
      reopened.close();
    },
    15000
  );
});

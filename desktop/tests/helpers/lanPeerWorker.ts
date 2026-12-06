/**
 * Standalone OS-process worker used by `multiProcessLan.test.ts` to verify
 * real cross-process LAN hosting, joining, Ed25519 authentication, signed
 * STIX-aligned threat report propagation, corroboration scoring, SQLite
 * durability, peer departure, and host shutdown.
 */

import crypto from "node:crypto";
import readline from "node:readline";
import { PROTOCOL_VERSION, type SignalingMessage } from "../../shared/protocol";
import {
  REPORT_SCHEMA_VERSION,
  computePayloadHash,
  indicatorKey,
  normalizeIndicator,
  validateSignedMessageStructure,
  type CtiPayload,
  type SignedThreatMessage,
  type ThreatOpinionPayload,
  type ThreatReportPayload,
} from "../../shared/reports";
import { computeAllIndicatorTrust } from "../../shared/trust";
import { SwarmSecDatabase } from "../../main/database";
import { IdentityKeyStore, verifyCanonicalSignature } from "../../main/keyStore";
import { LanSignalingClient } from "../../main/lanClient";
import { LanSignalingServer } from "../../main/signalingServer";

interface CommandMessage {
  id: number;
  cmd: string;
  args?: Record<string, unknown>;
}

const dataDir = process.env.SWARMSEC_WORKER_DATA_DIR;
if (!dataDir) {
  throw new Error("SWARMSEC_WORKER_DATA_DIR is required");
}

function sendLine(obj: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

async function main(): Promise<void> {
  const keyStore = new IdentityKeyStore(dataDir!);
  const db = await SwarmSecDatabase.open(dataDir!);
  let server: LanSignalingServer | null = null;
  let client: LanSignalingClient | null = null;
  let sequence = 0;

  const verifyAndPersist = (msg: SignedThreatMessage): boolean => {
    const struct = validateSignedMessageStructure(msg);
    if (!struct.ok) return false;
    const sigOk = verifyCanonicalSignature(
      msg.envelope.senderPublicKeyB64,
      msg.envelope,
      msg.signature
    );
    if (!sigOk) return false;
    db.saveMessage(msg, true, "relayed");
    return true;
  };

  const handleIncomingSignaling = (msg: SignalingMessage): void => {
    if (msg.type === "relay_threat_message") {
      const ok = verifyAndPersist(msg.message);
      sendLine({
        event: "threat_received",
        verified: ok,
        messageId: msg.message.envelope.messageId,
        kind: msg.message.payload.kind,
        senderPeerId: msg.message.envelope.senderPeerId,
      });
    } else if (msg.type === "peer_joined") {
      sendLine({ event: "peer_joined", peerId: msg.peer.peerId, role: msg.peer.role });
    } else if (msg.type === "peer_left") {
      sendLine({ event: "peer_left", peerId: msg.peerId, reason: msg.reason });
    } else if (msg.type === "host_shutdown") {
      sendLine({ event: "host_shutdown", reason: msg.reason });
    }
  };

  const signPayload = (payload: CtiPayload): SignedThreatMessage => {
    const summary = keyStore.getSummary();
    sequence += 1;
    const envelope = {
      schemaVersion: REPORT_SCHEMA_VERSION,
      messageId: `msg-${crypto.randomBytes(8).toString("hex")}`,
      senderPeerId: summary.peerId,
      senderPublicKeyB64: summary.publicKeyB64,
      sequenceNumber: sequence,
      timestamp: new Date().toISOString(),
      payloadHash: computePayloadHash(payload),
    };
    const signature = keyStore.signCanonical(envelope);
    return { envelope, signature, payload };
  };

  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    if (!line.trim()) return;
    const req = JSON.parse(line) as CommandMessage;
    try {
      switch (req.cmd) {
        case "whoami": {
          sendLine({ id: req.id, ok: true, result: keyStore.getSummary() });
          break;
        }
        case "start_host": {
          server = new LanSignalingServer({
            onSignalingMessage: handleIncomingSignaling,
          });
          const summary = keyStore.getSummary();
          const info = await server.start({
            port: 0,
            inviteTtlMinutes: 30,
            hostPeerId: summary.peerId,
            hostPublicKeyB64: summary.publicKeyB64,
            bindHost: "127.0.0.1",
          });
          sendLine({ id: req.id, ok: true, result: info });
          break;
        }
        case "join": {
          const address = String(req.args?.address ?? "");
          const inviteCode = String(req.args?.inviteCode ?? "");
          client = new LanSignalingClient(keyStore, {
            onSignalingMessage: handleIncomingSignaling,
            onStateChange: (state, detail) => {
              sendLine({ event: "state_change", state, detail });
            },
          });
          const joined = await client.connect(address, inviteCode);
          sendLine({ id: req.id, ok: true, result: joined });
          break;
        }
        case "send_indicator": {
          const rawVal = String(req.args?.value ?? "");
          const norm = normalizeIndicator("domain", rawVal);
          if (!norm.ok) throw new Error(norm.error);
          const now = Date.now();
          const payload: ThreatReportPayload = {
            schemaVersion: REPORT_SCHEMA_VERSION,
            kind: "indicator",
            reportId: `rep-${crypto.randomBytes(6).toString("hex")}`,
            indicatorType: "domain",
            indicatorValue: norm.value,
            stixPattern: `[domain-name:value = '${norm.value}']`,
            category: "c2",
            severity: "high",
            tlp: "GREEN",
            timestamp: new Date(now).toISOString(),
            expiresAt: new Date(now + 24 * 3600 * 1000).toISOString(),
            description: "Multi-process integration test indicator",
          };
          const signed = signPayload(payload);
          verifyAndPersist(signed);
          const relayMsg: SignalingMessage = {
            v: PROTOCOL_VERSION,
            type: "relay_threat_message",
            fromPeerId: signed.envelope.senderPeerId,
            message: signed,
          };
          if (server) {
            server.sendFromHost(relayMsg);
          } else if (client) {
            client.send(relayMsg);
          }
          sendLine({
            id: req.id,
            ok: true,
            result: {
              reportId: payload.reportId,
              indicatorKey: indicatorKey("domain", norm.value),
              messageId: signed.envelope.messageId,
            },
          });
          break;
        }
        case "send_opinion": {
          const payload: ThreatOpinionPayload = {
            schemaVersion: REPORT_SCHEMA_VERSION,
            kind: "opinion",
            opinionId: `op-${crypto.randomBytes(6).toString("hex")}`,
            targetReportId: String(req.args?.targetReportId ?? ""),
            targetIndicatorKey: String(req.args?.targetIndicatorKey ?? ""),
            verdict: "strongly-agree",
            tlp: "GREEN",
            timestamp: new Date().toISOString(),
            rationale: "Corroborated from independent OS process",
          };
          const signed = signPayload(payload);
          verifyAndPersist(signed);
          if (client) {
            client.send({
              v: PROTOCOL_VERSION,
              type: "relay_threat_message",
              fromPeerId: signed.envelope.senderPeerId,
              message: signed,
            });
          }
          sendLine({ id: req.id, ok: true, result: { opinionId: payload.opinionId } });
          break;
        }
        case "trust_summaries": {
          const records = db.listMessages();
          const summaries = computeAllIndicatorTrust(
            records.map((r) => ({ message: r.message, signatureValid: r.signatureValid }))
          );
          sendLine({ id: req.id, ok: true, result: { count: records.length, summaries } });
          break;
        }
        case "disconnect": {
          if (client) {
            await client.disconnect();
            client = null;
          }
          sendLine({ id: req.id, ok: true, result: { disconnected: true } });
          break;
        }
        case "stop_host": {
          if (server) {
            await server.stop("Multi-process test shutdown");
            server = null;
          }
          sendLine({ id: req.id, ok: true, result: { stopped: true } });
          break;
        }
        case "exit": {
          if (client) await client.disconnect();
          if (server) await server.stop("exit");
          db.close();
          sendLine({ id: req.id, ok: true, result: { exited: true } });
          process.exit(0);
          break;
        }
        default:
          sendLine({ id: req.id, ok: false, error: `Unknown command ${req.cmd}` });
      }
    } catch (err) {
      sendLine({
        id: req.id,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  sendLine({ event: "ready", peerId: keyStore.getSummary().peerId });
}

void main();

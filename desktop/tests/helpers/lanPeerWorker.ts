/**
 * Standalone OS-process worker used by `multiProcessLan.test.ts` to verify
 * real cross-process encrypted WSS hosting, joining, TLS certificate pinning,
 * Ed25519 challenge-response authentication, signed STIX 2.1 Indicator/Sighting/Opinion
 * propagation, local corroboration scoring, SQLite durability, leave, and shutdown.
 */

import crypto from "node:crypto";
import readline from "node:readline";
import { PROTOCOL_VERSION, type SignalingMessage } from "../../shared/protocol";
import {
  computePayloadHash,
  formatAsStixPattern,
  normalizeIndicator,
  REPORT_SCHEMA_VERSION,
  TLP_GREEN_MARKING_ID,
  validateSignedMessageStructure,
  type CtiPayload,
  type SignedThreatMessage,
  type StixIndicator,
  type StixOpinion,
  type StixSighting,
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
  const keyStore = new IdentityKeyStore(dataDir!, { allowInsecurePlaintext: true });
  const db = await SwarmSecDatabase.open(dataDir!);
  let server: LanSignalingServer | null = null;
  let client: LanSignalingClient | null = null;
  let sequence = 0;

  const verifyAndPersist = (msg: SignedThreatMessage): boolean => {
    const struct = validateSignedMessageStructure(msg);
    if (!struct.ok) return false;
    const sigOk = verifyCanonicalSignature(
      msg.envelope.sender_public_key_b64,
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
        messageId: msg.message.envelope.message_id,
        stixType: msg.message.payload.type,
        credentialId: msg.message.envelope.credential_id,
      });
    } else if (msg.type === "peer_joined") {
      sendLine({ event: "peer_joined", peerId: msg.peer.peerId, role: msg.peer.role });
    } else if (msg.type === "peer_left") {
      sendLine({ event: "peer_left", peerId: msg.peerId, reason: msg.reason });
    } else if (msg.type === "host_shutdown") {
      sendLine({ event: "host_shutdown", reason: msg.reason });
    }
  };

  const signPayload = (payload: CtiPayload, createdIso: string): SignedThreatMessage => {
    const summary = keyStore.getSummary();
    sequence += 1;
    const envelope = {
      schema_version: REPORT_SCHEMA_VERSION,
      credential_id: summary.peerId,
      sender_public_key_b64: summary.publicKeyB64,
      sequence_number: sequence,
      timestamp: createdIso,
      message_id: `msg-${crypto.randomUUID()}`,
      payload_hash: computePayloadHash(payload),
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
          const nowIso = new Date(now).toISOString();
          const pattern = formatAsStixPattern("domain", norm.value);
          const payload: StixIndicator = {
            spec_version: "2.1",
            type: "indicator",
            id: `indicator--${crypto.randomUUID()}`,
            created: nowIso,
            modified: nowIso,
            pattern,
            pattern_type: "stix",
            valid_from: nowIso,
            valid_until: new Date(now + 24 * 3600 * 1000).toISOString(),
            object_marking_refs: [TLP_GREEN_MARKING_ID],
            external_references: [],
          };
          const signed = signPayload(payload, nowIso);
          verifyAndPersist(signed);
          const relayMsg: SignalingMessage = {
            v: PROTOCOL_VERSION,
            type: "relay_threat_message",
            fromPeerId: signed.envelope.credential_id,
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
              indicatorId: payload.id,
              pattern,
              messageId: signed.envelope.message_id,
            },
          });
          break;
        }
        case "send_sighting": {
          const nowIso = new Date().toISOString();
          const payload: StixSighting = {
            spec_version: "2.1",
            type: "sighting",
            id: `sighting--${crypto.randomUUID()}`,
            created: nowIso,
            modified: nowIso,
            sighting_of_ref: String(req.args?.targetIndicatorId ?? ""),
            count: 1,
            object_marking_refs: [TLP_GREEN_MARKING_ID],
            external_references: [],
          };
          const signed = signPayload(payload, nowIso);
          verifyAndPersist(signed);
          const relayMsg: SignalingMessage = {
            v: PROTOCOL_VERSION,
            type: "relay_threat_message",
            fromPeerId: signed.envelope.credential_id,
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
              sightingId: payload.id,
              messageId: signed.envelope.message_id,
            },
          });
          break;
        }
        case "send_opinion": {
          const nowIso = new Date().toISOString();
          const payload: StixOpinion = {
            spec_version: "2.1",
            type: "opinion",
            id: `opinion--${crypto.randomUUID()}`,
            created: nowIso,
            modified: nowIso,
            opinion: "strongly-agree",
            object_refs: [String(req.args?.targetIndicatorId ?? "")],
            object_marking_refs: [TLP_GREEN_MARKING_ID],
          };
          const signed = signPayload(payload, nowIso);
          verifyAndPersist(signed);
          if (client) {
            client.send({
              v: PROTOCOL_VERSION,
              type: "relay_threat_message",
              fromPeerId: signed.envelope.credential_id,
              message: signed,
            });
          }
          sendLine({ id: req.id, ok: true, result: { opinionId: payload.id } });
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

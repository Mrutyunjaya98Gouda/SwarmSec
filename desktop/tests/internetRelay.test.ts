import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import {
  formatInternetInviteToken,
  hexDigestToBase64Url,
  PROTOCOL_VERSION,
  type SignalingMessage,
  MAX_HISTORY_BATCH_BYTES,
  MAX_HISTORY_IDS,
} from "@shared/protocol";
import { RELAY_PROTOCOL_VERSION } from "@shared/relayProtocol";
import {
  tlpLabelToMarkingRef,
  type SignedThreatMessage,
  type StixIndicator,
} from "@shared/reports";
import { SwarmSecRelayServer } from "../../relay/src/server";
import { IdentityKeyStore, verifyCanonicalSignature } from "../main/keyStore";
import { createSignedMessage } from "../main/messages";
import { InternetRelayClient } from "../main/relayClient";
import { InternetRelayHost } from "../main/relayHost";
import { generateEphemeralTlsIdentity } from "../main/tlsCert";

const tempDirs: string[] = [];

function makeTempKeyStore(): IdentityKeyStore {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-relay-test-"));
  tempDirs.push(dir);
  return new IdentityKeyStore(dir, { allowInsecurePlaintext: true });
}

function makeSignedIndicator(keyStore: IdentityKeyStore, ip: string): SignedThreatMessage {
  const now = new Date().toISOString();
  const payload: Omit<StixIndicator, "id"> = {
    type: "indicator",
    spec_version: "2.1",
    created: now,
    modified: now,
    name: `Malicious C2 ${ip}`,
    pattern: `[ipv4-addr:value = '${ip}']`,
    pattern_type: "stix",
    valid_from: now,
    valid_until: new Date(Date.now() + 3600_000).toISOString(),
    indicator_types: ["malicious-activity"],
    object_marking_refs: [tlpLabelToMarkingRef("GREEN")],
    external_references: [],
  };
  return createSignedMessage(keyStore, payload, { sequenceNumber: 1, timestamp: now });
}

async function waitFor(predicate: () => boolean, timeoutMs = 4_000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error("Timed out waiting for condition.");
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
});

describe("Host-Blind Internet Relay E2EE End-to-End", () => {
  it("connects Host + 2 Joiners over wss:// relay without ever exposing invite secret or STIX 2.1 plaintext, and rotates group key on peer departure", async () => {
    const tls = generateEphemeralTlsIdentity("localhost", {
      sanDns: ["localhost"],
      sanIps: ["127.0.0.1"],
    });
    const observedRelayFrames: string[] = [];
    const relay = new SwarmSecRelayServer({
      tls: { key: tls.keyPem, cert: tls.certPem },
      onRawFrame: (raw) => observedRelayFrames.push(raw),
    });
    const { url: relayUrl } = await relay.start(0, "127.0.0.1");

    const hostKs = makeTempKeyStore();
    const peerAKs = makeTempKeyStore();
    const peerBKs = makeTempKeyStore();

    const hostInbox: SignalingMessage[] = [];
    const peerAInbox: SignalingMessage[] = [];
    const peerBInbox: SignalingMessage[] = [];

    const host = new InternetRelayHost(
      hostKs,
      { onSignalingMessage: (m) => hostInbox.push(m) },
      { tlsCa: tls.certPem }
    );
    const peerA = new InternetRelayClient(
      peerAKs,
      { onSignalingMessage: (m) => peerAInbox.push(m), onStateChange: () => {} },
      { tlsCa: tls.certPem }
    );
    const peerB = new InternetRelayClient(
      peerBKs,
      { onSignalingMessage: (m) => peerBInbox.push(m), onStateChange: () => {} },
      { tlsCa: tls.certPem }
    );

    try {
      const hostInfo = await host.start({ relayUrl, inviteTtlMinutes: 30 });
      expect(hostInfo.transport).toBe("internet");
      expect(hostInfo.transportSecurity).toBe("wss-relay-e2ee");
      expect(hostInfo.roomId).toMatch(/^room-[a-f0-9]{32}$/);

      // Joiner A & B connect using ONLY the single internet invite token (embedded wss:// relay URL)
      const joinA = await peerA.connect(hostInfo.inviteCode);
      expect(joinA.hostPeerId).toBe(hostKs.getSummary().peerId);
      expect(joinA.peers.length).toBe(2);

      const joinB = await peerB.connect(hostInfo.inviteCode);
      expect(joinB.peers.length).toBe(3);

      // Peer A broadcasts a signed TLP:GREEN STIX 2.1 indicator through the blind relay
      const secretIp = "198.51.100.77";
      const signedIndicator = makeSignedIndicator(peerAKs, secretIp);
      peerA.send({
        v: PROTOCOL_VERSION,
        type: "relay_threat_message",
        fromPeerId: peerAKs.getSummary().peerId,
        message: signedIndicator,
      });

      await waitFor(
        () =>
          hostInbox.some(
            (m) =>
              m.type === "relay_threat_message" &&
              m.message.envelope.message_id === signedIndicator.envelope.message_id
          ) &&
          peerBInbox.some(
            (m) =>
              m.type === "relay_threat_message" &&
              m.message.envelope.message_id === signedIndicator.envelope.message_id
          )
      );

      // Verify inner RFC 8785 + Ed25519 signature at receiver
      const receivedAtB = peerBInbox.find(
        (m) =>
          m.type === "relay_threat_message" &&
          m.message.envelope.message_id === signedIndicator.envelope.message_id
      );
      expect(receivedAtB?.type).toBe("relay_threat_message");
      if (receivedAtB && receivedAtB.type === "relay_threat_message") {
        expect(
          verifyCanonicalSignature(
            receivedAtB.message.envelope.sender_public_key_b64,
            receivedAtB.message.envelope,
            receivedAtB.message.signature
          )
        ).toBe(true);
      }

      // The largest history messages still fit through the relay, and only the addressee gets them.
      const history = {
        v: PROTOCOL_VERSION,
        fromPeerId: peerAKs.getSummary().peerId,
        toPeerId: peerBKs.getSummary().peerId,
      } as const;
      const ids = Array.from({ length: MAX_HISTORY_IDS }, () => signedIndicator.envelope.message_id);
      const size = JSON.stringify(signedIndicator).length;
      const messages = Array.from(
        { length: Math.floor(MAX_HISTORY_BATCH_BYTES / size) },
        () => signedIndicator
      );
      peerA.send({ ...history, type: "history_ids", after: null, upTo: null, ids });
      peerA.send({ ...history, type: "history_batch", messages, done: true });
      peerB.send({
        ...history,
        fromPeerId: history.toPeerId,
        toPeerId: hostKs.getSummary().peerId,
        type: "history_batch",
        messages,
        done: false,
      });
      await waitFor(
        () =>
          peerBInbox.filter((m) => m.type === "history_ids" || m.type === "history_batch").length ===
            2 && hostInbox.some((m) => m.type === "history_batch" && !m.done)
      );
      expect(hostInbox.filter((m) => m.type.startsWith("history_"))).toHaveLength(1);

      // Confidentiality assertion: the relay server MUST NEVER observe inviteSecret or indicator plaintext
      const inviteSecretPrefix = hostInfo.inviteCode.split(".")[0];
      const allRelayTraffic = observedRelayFrames.join("\n");
      expect(allRelayTraffic).not.toContain(inviteSecretPrefix);
      expect(allRelayTraffic).not.toContain(secretIp);
      expect(allRelayTraffic).not.toContain("Malicious C2");
      expect(allRelayTraffic).not.toContain("groupKeyB64");

      // Group key epoch rotation on Peer B departure
      const epochBeforeLeave = peerA.getGroupKeyEpoch();
      expect(epochBeforeLeave).toBe(1);
      await peerB.disconnect();

      await waitFor(() => peerA.getGroupKeyEpoch() === 2);
      expect(peerA.getGroupKeyEpoch()).toBe(2);

      // Host sends a new indicator under epoch 2 -> Peer A receives & decrypts cleanly
      const postLeaveMsg = makeSignedIndicator(hostKs, "203.0.113.99");
      host.sendFromHost({
        v: PROTOCOL_VERSION,
        type: "relay_threat_message",
        fromPeerId: hostKs.getSummary().peerId,
        message: postLeaveMsg,
      });
      await waitFor(() =>
        peerAInbox.some(
          (m) =>
            m.type === "relay_threat_message" &&
            m.message.envelope.message_id === postLeaveMsg.envelope.message_id
        )
      );

      // Invite revocation blocks new joins
      host.revokeInvite();
      const peerCKs = makeTempKeyStore();
      const peerC = new InternetRelayClient(
        peerCKs,
        { onSignalingMessage: () => {}, onStateChange: () => {} },
        { tlsCa: tls.certPem }
      );
      await expect(peerC.connect(hostInfo.inviteCode)).rejects.toThrow(/REVOKED_INVITE/);
    } finally {
      await peerA.disconnect();
      await peerB.disconnect();
      await host.stop();
      await relay.stop();
    }
  });

  it("aborts with HOST_KEY_PIN_MISMATCH before revealing invite secret if host Ed25519 key does not match invite pin", async () => {
    const tls = generateEphemeralTlsIdentity("localhost", {
      sanDns: ["localhost"],
      sanIps: ["127.0.0.1"],
    });
    const observedFrames: string[] = [];
    const relay = new SwarmSecRelayServer({
      tls: { key: tls.keyPem, cert: tls.certPem },
      onRawFrame: (raw) => observedFrames.push(raw),
    });
    const { url: relayUrl } = await relay.start(0, "127.0.0.1");

    const hostKs = makeTempKeyStore();
    const joinerKs = makeTempKeyStore();
    const host = new InternetRelayHost(
      hostKs,
      { onSignalingMessage: () => {} },
      { tlsCa: tls.certPem }
    );
    const joiner = new InternetRelayClient(
      joinerKs,
      { onSignalingMessage: () => {}, onStateChange: () => {} },
      { tlsCa: tls.certPem }
    );

    try {
      const hostInfo = await host.start({ relayUrl, inviteTtlMinutes: 30 });
      const wrongPin = hexDigestToBase64Url("f".repeat(64));
      const secret = hostInfo.inviteCode.split(".")[0];
      const forgedInvite = formatInternetInviteToken({
        secret,
        roomId: hostInfo.roomId!,
        hostKeyPinB64Url: wrongPin,
        relayUrl,
      });

      await expect(joiner.connect(forgedInvite)).rejects.toThrow(/HOST_KEY_PIN_MISMATCH/);

      // Ensure Joiner NEVER transmitted any encrypted auth_response after detecting pin mismatch
      const joinerSentEncrypted = observedFrames.some((f) => {
        try {
          const j = JSON.parse(f) as { type?: string; fromPeerId?: string };
          return j.type === "relay_encrypted_frame" && j.fromPeerId === joinerKs.getSummary().peerId;
        } catch {
          return false;
        }
      });
      expect(joinerSentEncrypted).toBe(false);
    } finally {
      await joiner.disconnect();
      await host.stop();
      await relay.stop();
    }
  });

  it("blocks un-admitted peers from broadcasting frames through the relay", async () => {
    const tls = generateEphemeralTlsIdentity("localhost", {
      sanDns: ["localhost"],
      sanIps: ["127.0.0.1"],
    });
    const relay = new SwarmSecRelayServer({
      tls: { key: tls.keyPem, cert: tls.certPem },
    });
    const { url: relayUrl } = await relay.start(0, "127.0.0.1");
    const hostKs = makeTempKeyStore();
    const host = new InternetRelayHost(
      hostKs,
      { onSignalingMessage: () => {} },
      { tlsCa: tls.certPem }
    );

    try {
      const hostInfo = await host.start({ relayUrl, inviteTtlMinutes: 30 });
      const rawWs = new WebSocket(relayUrl, { ca: tls.certPem, rejectUnauthorized: true });
      const errorMsg = await new Promise<string>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("Timed out")), 3_000);
        rawWs.once("open", () => {
          rawWs.send(
            JSON.stringify({
              v: RELAY_PROTOCOL_VERSION,
              type: "relay_join_room",
              roomId: hostInfo.roomId,
              peerId: "peer-deadbeefcafe00000000000000000000",
              peerX25519PubB64: "A".repeat(44),
            })
          );
          // Immediately attempt unauthorized room broadcast before host admission
          rawWs.send(
            JSON.stringify({
              v: RELAY_PROTOCOL_VERSION,
              type: "relay_encrypted_frame",
              roomId: hostInfo.roomId,
              fromPeerId: "peer-deadbeefcafe00000000000000000000",
              scope: "group",
              keyEpoch: 1,
              ivB64: "AAAAAAAAAAAAAAAA",
              ciphertextB64: "U1BBTV9QQVlMT0FE",
              tagB64: "VEVTVF9BVVRIX1RBRw==",
            })
          );
        });
        rawWs.on("message", (raw) => {
          const text = raw.toString("utf8");
          if (text.includes("UNAUTHORIZED")) {
            clearTimeout(timer);
            resolve(text);
          }
        });
      });
      expect(errorMsg).toContain("UNAUTHORIZED");
      rawWs.close();
    } finally {
      await host.stop();
      await relay.stop();
    }
  });
});

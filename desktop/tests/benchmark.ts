/**
 * Measures the desktop app's main process and the relay on this machine: npm run benchmark
 *
 * docs/BENCHMARKS.md has the results of one machine. Only compare numbers of the same machine.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PROTOCOL_VERSION, type SignalingMessage } from "@shared/protocol";
import { TLP_GREEN_MARKING_ID, type SignedThreatMessage } from "@shared/reports";
import { computeAllIndicatorTrust } from "@shared/trust";
import { SwarmSecRelayServer } from "../../relay/src/server";
import { SwarmSecDatabase } from "../main/database";
import { listRecords, receiveMessage } from "../main/inbox";
import { IdentityKeyStore } from "../main/keyStore";
import { createSignedMessage } from "../main/messages";
import { RegistrarClient } from "../main/registrarClient";
import { InternetRelayClient } from "../main/relayClient";
import { InternetRelayHost } from "../main/relayHost";
import { generateEphemeralTlsIdentity } from "../main/tlsCert";

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-benchmark-"));
const keyStore = (name: string) => new IdentityKeyStore(path.join(dir, name), { allowInsecurePlaintext: true });
const show = (what: string, value: string) => process.stdout.write(`| ${what} | ${value} |\n`);
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const timed = async (work: () => unknown): Promise<number> => {
  const start = performance.now();
  await work();
  return performance.now() - start;
};

function report(from: IdentityKeyStore, n: number): SignedThreatMessage {
  const now = new Date().toISOString();
  return createSignedMessage(
    from,
    {
      spec_version: "2.1",
      type: "indicator",
      created: now,
      modified: now,
      pattern: `[domain-name:value = 'host-${n}.bench.net']`,
      pattern_type: "stix",
      valid_from: now,
      object_marking_refs: [TLP_GREEN_MARKING_ID],
      external_references: [],
    },
    { sequenceNumber: n + 1, timestamp: now }
  );
}

async function measureStore(): Promise<void> {
  const database = await SwarmSecDatabase.open(path.join(dir, "store"));
  const context = { database, registrar: new RegistrarClient(), registrarUrl: "" };
  const senders = Array.from({ length: 12 }, (_, i) => keyStore(`sender-${i}`));
  let received = 0;
  for (const total of [1_000, 5_000, 20_000]) {
    // Four senders report each indicator.
    const messages = Array.from({ length: total - received }, (_, i) =>
      report(senders[(received + i) % senders.length], Math.floor((received + i) / 4))
    );
    let stored = 0;
    const ms = await timed(async () => {
      for (const message of messages) stored += Number((await receiveMessage(message, "relayed", context)).stored);
    });
    received = total;
    show(`Check and store reports, up to ${total} in the store`, `${Math.round((messages.length / ms) * 1000)} per second`);
    if (stored !== messages.length) throw new Error(`Only ${stored} of ${messages.length} were stored`);
    let indicators = 0;
    const ranking = await timed(() => {
      indicators = computeAllIndicatorTrust(listRecords(context)).length;
    });
    show(`Rank ${indicators} indicators from ${total} reports`, `${Math.round(ranking)} ms`);
  }
  const own = report(keyStore("own"), 0);
  show("Save an own report with 20,000 in the store", `${Math.round(await timed(() => database.saveMessage(own, "local")))} ms`);
  database.close();
  const file = fs.statSync(path.join(dir, "store", "swarmsec.sqlite")).size;
  show("Start with that store", `${Math.round(await timed(() => SwarmSecDatabase.open(path.join(dir, "store"))))} ms (${Math.round(file / 2 ** 20)} MB)`);
}

async function measureRelay(): Promise<void> {
  const members = 31;
  const tls = generateEphemeralTlsIdentity("localhost", { sanIps: ["127.0.0.1"] });
  const relay = new SwarmSecRelayServer({
    tls: { key: tls.keyPem, cert: tls.certPem },
    maxConnectionsPerMinutePerIp: 1_000, // here all of them come from one address
  });
  const { url } = await relay.start(0, "127.0.0.1");
  const host = new InternetRelayHost(keyStore("host"), { onSignalingMessage: () => {} }, { tlsCa: tls.certPem });
  const { inviteCode } = await host.start({ relayUrl: url, inviteTtlMinutes: 30 });
  let delays: number[] = [];
  const sentAt = new Map<string, number>();
  const clients: InternetRelayClient[] = [];
  const joining = await timed(async () => {
    for (let i = 0; i < members; i++) {
      const client = new InternetRelayClient(
        keyStore(`member-${i}`),
        {
          onStateChange: () => {},
          onSignalingMessage: (m: SignalingMessage) => {
            if (m.type === "relay_threat_message") delays.push(performance.now() - sentAt.get(m.message.envelope.message_id)!);
          },
        },
        { tlsCa: tls.certPem }
      );
      await client.connect(inviteCode);
      clients.push(client);
    }
  });
  show(`${members} members join a session, one after the other`, `${Math.round(joining)} ms`);
  const { peerId } = keyStore("host").getSummary();
  for (const perSecond of [5, 25, 100]) {
    delays = [];
    const seconds = 4;
    for (let i = 0; i < perSecond * seconds; i++) {
      const message = report(keyStore("host"), i);
      sentAt.set(message.envelope.message_id, performance.now());
      host.sendFromHost({ v: PROTOCOL_VERSION, type: "relay_threat_message", fromPeerId: peerId, message });
      await sleep(1000 / perSecond);
    }
    await sleep(500);
    delays.sort((a, b) => a - b);
    const share = (delays.length / (perSecond * seconds * members)) * 100;
    show(
      `Relay: ${perSecond} reports per second to ${members} members`,
      `${share.toFixed(0)} % arrive, half within ${Math.round(delays[delays.length >> 1])} ms, 99 % of them within ${Math.round(delays[Math.floor(delays.length * 0.99)])} ms`
    );
  }
  for (const client of clients) await client.disconnect();
  await host.stop();
  await relay.stop();
}

async function main(): Promise<void> {
  console.log = () => {}; // the app's own log lines
  const cpus = os.cpus();
  process.stdout.write(`${cpus[0].model}, ${cpus.length} cores, ${os.type()}, Node ${process.versions.node}\n\n`);
  process.stdout.write("| Desktop app and relay | Result |\n|---|---|\n");
  await measureStore();
  await measureRelay();
}

main()
  .catch((error: unknown) => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(() => fs.rmSync(dir, { recursive: true, force: true }));

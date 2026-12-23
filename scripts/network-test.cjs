#!/usr/bin/env node
"use strict";

// Runs two copies of the packaged app on separate machines, which are Linux network namespaces, and
// disturbs the network between them. Needs Linux, root, iproute2, nftables and a display:
//
//   sudo xvfb-run -a node scripts/network-test.cjs <path to the program> [lan | loss | internet]...

const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { apps, startApp, stopApps, waitFor } = require("./lib/app.cjs");
const { Network } = require("./lib/network.cjs");

const [program, ...wanted] = process.argv.slice(2);
if (!program) {
  console.error("Usage: network-test.cjs <path to the program> [lan | loss | internet]...");
  process.exit(2);
}
const root = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-network-"));
const networks = [];
const PORT = 9443;
/** The app must notice a silent peer after three missed heartbeats. */
const NOTICE_SECONDS = 30;
const RECOVER_SECONDS = 45;

function makeNetwork(name) {
  const network = new Network(name);
  networks.push(network);
  const report = (text) => console.log(`ok   ${name.padEnd(8)} ${text}`);
  const start = (who, machine, env) =>
    startApp(`${name}-${who}`, path.join(root, `${name}-${who}`),
      [...machine.command, path.resolve(program), "--no-sandbox"], { pipes: true, env });
  return { network, report, start };
}

async function publish(app, address) {
  await app.click("Threat Intel");
  await waitFor("the report form", () => app.run(() => Boolean(document.querySelector("#ind-val"))));
  await app.fill("#ind-val", address);
  await app.click("Sign & Broadcast Report");
  await has(app, address);
}

/** Waits for a report, and returns how it came: "local", "direct" or "relayed". */
const has = (app, address, seconds) =>
  waitFor(`${address} at ${app.name}`, () =>
    app.run(async (wantedAddress) => {
      const all = await window.swarmsec.listStoredMessages();
      const found = all.find((m) => m.message.payload.pattern?.includes(`'${wantedAddress}'`));
      return found?.counts ? found.transportMode : null;
    }, address), seconds);

async function host(app, relayUrl) {
  await app.click("Start / Join");
  if (relayUrl) {
    await app.click("Internet (Any WiFi)");
    await waitFor("the relay field", () => app.run(() => Boolean(document.querySelector("#host-relay-url"))));
    await app.fill("#host-relay-url", relayUrl);
    await app.click("Start Internet Host Session");
  } else {
    await app.fill("#host-port", String(PORT));
    await app.click("Start LAN Host Session");
  }
  return waitFor("the invite", async () => /SWARM(-\w{4}){4}\.\S+/.exec(await app.text())?.[0]);
}

async function join(app, invite, address) {
  await app.click("Start / Join");
  if (!address) await app.click("Internet (Any WiFi)");
  await waitFor("the invite field", () => app.run(() => Boolean(document.querySelector("#join-invite"))));
  if (address) await app.fill("#join-address", address);
  await app.fill("#join-invite", invite);
  await app.click(address ? "Authenticate & Join LAN Mesh" : "Authenticate & Join Internet Mesh");
}

const state = (app) => app.run(() => document.querySelector("[data-connection-state]").dataset.connectionState);
const becomes = (app, wantedStates, seconds) =>
  waitFor(`${app.name} to be ${wantedStates}`, async () => wantedStates.includes(await state(app)), seconds);

/** Both publish while they are apart. After the connection is back, each must have both. */
async function missedReportsArrive(a, b, number) {
  await publish(a, `198.18.${number}.1`);
  await publish(b, `198.18.${number}.2`);
  return async () => {
    await has(a, `198.18.${number}.2`, RECOVER_SECONDS);
    await has(b, `198.18.${number}.1`, RECOVER_SECONDS);
  };
}

async function lan() {
  const { network, report, start } = makeNetwork("lan");
  const [{ machine: one, cable }, { machine: two }] = network.pair();
  let [a, b] = await Promise.all([start("a", one), start("b", two)]);

  const invite = await host(a);
  await join(b, invite, `192.168.77.10:${PORT}`);
  await becomes(b, ["connected"]);
  await new Promise((resolve) => setTimeout(resolve, 6000)); // a direct connection may take 4.5 s
  await publish(a, "198.18.0.1");
  await publish(b, "198.18.0.2");
  report(`the reports arrive (${await has(b, "198.18.0.1")}, ${await has(a, "198.18.0.2")})`);

  cable.pull();
  const begin = Date.now();
  await becomes(b, ["disconnected", "reconnecting"], NOTICE_SECONDS);
  report(`the guest notices after ${Math.round((Date.now() - begin) / 1000)} s that the host is gone`);
  const arrive = await missedReportsArrive(a, b, 1);
  cable.putBack();
  await arrive();
  report("the guest comes back by itself, and both have what they missed");

  // Received reports are written within half a second. Killed earlier, the app gets them again
  // from the other peers.
  await new Promise((resolve) => setTimeout(resolve, 1000));
  process.kill(-a.process.pid, "SIGKILL");
  await becomes(b, ["disconnected", "reconnecting"], NOTICE_SECONDS);
  a = await start("a", one);
  for (const address of ["198.18.0.1", "198.18.0.2", "198.18.1.1", "198.18.1.2"]) {
    await has(a, address);
  }
  report("the host's app is killed, and starts again with all reports");
}

async function loss() {
  const { network, report, start } = makeNetwork("loss");
  const [one, two] = network.pair().map(({ machine }) => machine);
  Network.lose(one, 10);
  Network.lose(two, 10);
  const [a, b] = await Promise.all([start("a", one), start("b", two)]);

  await join(b, await host(a), `192.168.77.10:${PORT}`);
  await becomes(b, ["connected"]);
  for (let i = 1; i <= 5; i++) {
    await publish(a, `198.18.2.${i}`);
    await publish(b, `198.18.3.${i}`);
  }
  const modes = new Set();
  for (let i = 1; i <= 5; i++) {
    modes.add(await has(b, `198.18.2.${i}`, RECOVER_SECONDS));
    modes.add(await has(a, `198.18.3.${i}`, RECOVER_SECONDS));
  }
  const lost = Network.lost(one) + Network.lost(two);
  if (!lost) throw new Error("no packet was lost, so this proves nothing");
  report(`all 10 reports arrive with 10 % packet loss (${lost} packets lost, ${[...modes]})`);
}

function makeCertificate(address) {
  const file = (name) => path.join(root, name);
  const openssl = (...args) => execFileSync("/usr/bin/openssl", args, { stdio: "pipe" });
  const ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"];
  openssl("req", "-x509", ...ec, "-keyout", file("ca.key"), "-out", file("ca.pem"),
    "-subj", "/CN=network test CA", "-days", "2");
  openssl("req", "-x509", ...ec, "-keyout", file("relay.key"), "-out", file("relay.pem"),
    "-CA", file("ca.pem"), "-CAkey", file("ca.key"), "-subj", "/CN=relay", "-days", "2",
    "-addext", `subjectAltName=IP:${address}`, "-addext", "basicConstraints=critical,CA:FALSE");
  return { ca: file("ca.pem"), cert: file("relay.pem"), key: file("relay.key") };
}

async function internet() {
  const { network, report, start } = makeNetwork("internet");
  const wan = network.switch("wan");
  const server = network.machine("server");
  network.plug(server, "eth0", "198.51.100.1/24", wan);
  // Both homes use the same private addresses, as most homes do.
  const homes = ["198.51.100.10/24", "198.51.100.20/24"].map((address, i) => {
    const { home } = network.router(`router${i}`, wan, address);
    const machine = network.machine(`pc${i}`);
    const cable = network.plug(machine, "eth0", "192.168.1.2/24", home);
    machine.ip("route", "add", "default", "via", "192.168.1.1");
    return { machine, cable };
  });

  const { ca, cert, key } = makeCertificate("198.51.100.1");
  const bundle = path.join(root, "relay-server.cjs");
  require("esbuild").buildSync({
    entryPoints: [path.join(__dirname, "../relay/src/server.ts")],
    bundle: true, platform: "node", outfile: bundle, logLevel: "error",
  });
  const frames = path.join(root, "frames.log");
  const startRelay = async () => {
    const relay = Network.start(server, [path.join(__dirname, "lib/relay.cjs"), bundle, cert, key, frames]);
    await waitFor("the relay", () => Network.reaches(homes[0].machine, "198.51.100.1", 443));
    return relay;
  };
  let relay = await startRelay();

  const env = { SSL_CERT_FILE: ca }; // stands for the certificates that the system trusts
  const [a, b] = await Promise.all(homes.map(({ machine }, i) => start("ab"[i], machine, env)));
  const invite = await host(a, "wss://198.51.100.1");
  if (Network.reaches(homes[1].machine, "198.51.100.10", PORT)) {
    throw new Error("the router lets connections in, so this proves nothing");
  }
  await join(b, invite);
  await becomes(b, ["connected"]);
  await publish(a, "198.18.4.1");
  await publish(b, "198.18.4.2");
  report(`the reports get from home to home (${await has(b, "198.18.4.1")}, ${await has(a, "198.18.4.2")})`);

  const separate = async (what, cut, repair, number) => {
    const begin = Date.now();
    await cut();
    await becomes(b, ["disconnected", "reconnecting", "error"], NOTICE_SECONDS);
    report(`${what}: the guest notices after ${Math.round((Date.now() - begin) / 1000)} s`);
    const arrive = await missedReportsArrive(a, b, number);
    await repair();
    await arrive();
    report(`${what}: the session comes back, and both have what they missed`);
  };
  await separate("the host's network fails", homes[0].cable.pull, homes[0].cable.putBack, 5);
  await separate("the guest's network fails", homes[1].cable.pull, homes[1].cable.putBack, 6);
  await separate("the relay restarts", () => relay.kill("SIGKILL"),
    async () => { relay = await startRelay(); }, 7);

  relay.kill();
  const seen = fs.readFileSync(frames, "utf8");
  const secret = invite.slice(0, "SWARM-XXXX-XXXX-XXXX-XXXX".length);
  if (!seen.includes("relay_encrypted_frame")) throw new Error("the relay saw no frames");
  if (/198\.18|"indicator"|marking-definition/.test(seen) || seen.includes(secret)) {
    throw new Error("the relay saw something that it must not see");
  }
  report(`the relay saw ${seen.split("\n").length - 1} frames, none with a report or the invite's secret`);
}

const scenarios = { lan, loss, internet };

async function main() {
  const names = wanted.length > 0 ? wanted : Object.keys(scenarios);
  const results = await Promise.allSettled(names.map((name) => scenarios[name]()));
  results.forEach((result, i) => {
    if (result.status === "fulfilled") return;
    process.exitCode = 1;
    console.error(`\nFAILED ${names[i]}: ${result.reason.stack}`);
    for (const app of apps.filter((other) => other.name.startsWith(names[i]))) {
      console.error(`\n--- output of ${app.name}\n${app.log.slice(-3000)}`);
    }
  });
}

function cleanUp() {
  stopApps();
  setTimeout(() => {
    for (const network of networks) network.remove();
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 });
    process.exit();
  }, 2000);
}

main().then(cleanUp, (error) => {
  console.error(error);
  process.exitCode = 1;
  cleanUp();
});

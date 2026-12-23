#!/usr/bin/env node
"use strict";

// Starts a packaged app twice and uses its window like two analysts would: one hosts, the other
// joins, one sends a report and the other must receive it as verified.
//
//   node scripts/smoke-packaged.cjs <path to the program> [arguments for the program]

const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { apps, assert, freePort, startApp, stopApps, waitFor } = require("./lib/app.cjs");

const [program, ...programArgs] = process.argv.slice(2);
if (!program) {
  console.error("Usage: node scripts/smoke-packaged.cjs <path to the program> [arguments]");
  process.exit(2);
}

const root = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-smoke-"));

// Everything that the browser engine wants from the outside goes to this proxy, which only notes it.
const outside = { port: 0, requests: [] };
async function watchTheOutside() {
  const proxy = http.createServer((request, response) => {
    outside.requests.push(request.url);
    response.writeHead(502).end();
  });
  proxy.on("connect", (request, socket) => {
    outside.requests.push(request.url);
    socket.destroy();
  });
  await new Promise((resolve) => proxy.listen(0, "127.0.0.1", resolve));
  proxy.unref();
  outside.port = proxy.address().port;
}

const start = (name) =>
  startApp(name, path.join(root, name), [
    program,
    ...programArgs,
    `--proxy-server=http://127.0.0.1:${outside.port}`,
  ]);

async function main() {
  await watchTheOutside();
  const host = await start("host");
  const guest = await start("guest");
  await host.sees("Start LAN Host Session");
  await guest.sees("Join a Network");
  assert(true, "both windows open and show the start page in LAN mode");

  const page = await host.run(async () => {
    const outcome = (promise) => promise.then(() => "allowed", () => "blocked");
    const settings = await window.swarmsec.getSettings();
    window.open("https://example.invalid/", "_blank", "noopener");
    return {
      url: location.href,
      fetch: await outcome(fetch("https://example.invalid/")),
      eval: await outcome((async () => window.eval("1"))()),
      node: typeof window.require + typeof window.process,
      relay: settings.internetRelayUrl,
      stun: settings.enableStun,
    };
  });
  assert(page.url === "app://swarmsec/", "the page has its own origin");
  assert(page.eval === "blocked" && page.fetch === "blocked", "the page can't eval or fetch");
  assert(page.node === "undefinedundefined", "the page has no Node");
  assert((await host.pages()).length === 1, "the page can't open a window");
  assert(page.relay === "" && page.stun === false, "no outside server is configured");

  await host.click("Threat Intel");
  await waitFor("the report form", () => host.run(() => Boolean(document.querySelector("#ind-val"))));
  await host.fill("#ind-val", "203.0.113.76");
  await host.click("Sign & Broadcast Report");
  await host.sees("203.0.113.76");
  await host.click("Start / Join");

  const port = await freePort();
  await host.fill("#host-port", String(port));
  await host.click("Start LAN Host Session");
  await host.sees("INVITE TOKEN");
  await host.screenshot("host");
  const invite = (await host.text()).match(/SWARM-[\w-]+\.[\w-]+/)[0];
  await guest.fill("#join-address", `127.0.0.1:${port}`);
  await guest.fill("#join-invite", invite);
  await guest.click("Authenticate & Join LAN Mesh");
  await waitFor("the guest to be connected", async () => /connected/i.test(await guest.text()));
  await host.sees("Peer joined");
  assert(true, "the guest joined with the invite");

  await guest.click("Threat Intel");
  await waitFor("the report form", () => guest.run(() => Boolean(document.querySelector("#ind-val"))));
  await guest.sees("203.0.113.76");
  assert(true, "the guest received the report that the host made before");
  await guest.fill("#ind-val", "203.0.113.77");
  await guest.click("Sign & Broadcast Report");
  const stored = await waitFor("the report at the host", () =>
    host.run(async () => {
      const all = await window.swarmsec.listStoredMessages();
      return all.find((m) => JSON.stringify(m.message.payload).includes("203.0.113.77"));
    })
  );
  assert(stored.counts === true, `the host received a verified report (${stored.transportMode})`);
  await host.click("Threat Intel");
  await host.sees("203.0.113.77");
  assert(true, "the host shows the report");
  assert(!/Score 0\.50/.test(await host.text()), "a single report counts nothing");
  await guest.fill("#ind-val", "203.0.113.76"); // what the host has reported too
  await guest.click("Sign & Broadcast Report");
  await host.sees("Score 0.50");
  await host.click("Why?");
  await host.sees("severity:high");
  await host.screenshot("report");
  assert(true, "a second report of the same address raises its score");
  await new Promise((resolve) => setTimeout(resolve, 5000));
  assert(outside.requests.length === 0, `the app asks nobody outside (${outside.requests})`);
}

main()
  .then(
    () => console.log(`\nThe package works on ${process.platform} ${process.arch}.`),
    (error) => {
      console.error(`\nFAILED: ${error.message}`);
      for (const app of apps) console.error(`\n--- output of ${app.name}\n${app.log.slice(-4000)}`);
      process.exitCode = 1;
    }
  )
  .finally(() => {
    stopApps();
    setTimeout(() => {
      fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 });
      process.exit();
    }, 2000);
  });

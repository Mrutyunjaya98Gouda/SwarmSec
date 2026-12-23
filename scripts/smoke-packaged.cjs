#!/usr/bin/env node
"use strict";

// Starts a packaged app twice and uses its window like two analysts would: one hosts, the other
// joins, one sends a report and the other must receive it as verified.
//
//   node scripts/smoke-packaged.cjs <path to the program> [arguments for the program]

const { spawn } = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const { WebSocket } = require("ws");

const [program, ...programArgs] = process.argv.slice(2);
if (!program) {
  console.error("Usage: node scripts/smoke-packaged.cjs <path to the program> [arguments]");
  process.exit(2);
}

const root = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-smoke-"));
const shots = process.env.SMOKE_SCREENSHOTS;
const apps = [];

const freePort = () =>
  new Promise((resolve) => {
    const server = net.createServer().listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });

async function waitFor(what, check, seconds = 30) {
  const end = Date.now() + seconds * 1000;
  let last;
  while (Date.now() < end) {
    try {
      const value = await check();
      if (value) return value;
    } catch (error) {
      last = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  const cause = last ? ` (${last.message})` : "";
  throw new Error(`Timed out waiting for ${what}${cause}`);
}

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

async function start(name) {
  const port = await freePort();
  const app = { name, log: "" };
  app.process = spawn(
    program,
    [
      ...programArgs,
      "--insecure-test-keystore",
      `--user-data-dir=${path.join(root, name)}`,
      `--remote-debugging-port=${port}`,
      `--proxy-server=http://127.0.0.1:${outside.port}`,
    ],
    { stdio: ["ignore", "pipe", "pipe"], detached: process.platform !== "win32" }
  );
  for (const stream of [app.process.stdout, app.process.stderr]) {
    stream.on("data", (data) => (app.log += data));
  }
  app.process.on("error", (error) => (app.log += error.message));
  apps.push(app);

  app.pages = async () => {
    const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    return targets.filter((target) => target.type === "page");
  };
  const page = await waitFor(`the window of ${name}`, async () => {
    if (app.process.exitCode !== null) throw new Error(`exited with ${app.process.exitCode}`);
    return (await app.pages())[0];
  });
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => ws.once("open", resolve).once("error", reject));
  const waiting = new Map();
  let id = 0;
  ws.on("message", (raw) => {
    const reply = JSON.parse(raw);
    waiting.get(reply.id)?.(reply);
    waiting.delete(reply.id);
  });
  app.call = (method, params = {}) =>
    new Promise((resolve, reject) => {
      waiting.set(++id, (r) => (r.error ? reject(new Error(r.error.message)) : resolve(r.result)));
      ws.send(JSON.stringify({ id, method, params }));
    });
  app.run = async (fn, ...args) => {
    const { result, exceptionDetails } = await app.call("Runtime.evaluate", {
      expression: `(${fn})(...${JSON.stringify(args)})`,
      awaitPromise: true,
      returnByValue: true,
      userGesture: true,
    });
    if (exceptionDetails) {
      throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    }
    return result.value;
  };
  app.text = () => app.run(() => document.body.innerText);
  app.sees = (text, seconds) =>
    waitFor(`"${text}" in the window of ${name}`, async () => (await app.text()).includes(text), seconds);
  app.click = (label) =>
    waitFor(`the button "${label}" of ${name}`, () =>
      app.run((wanted) => {
        const button = [...document.querySelectorAll("button")].find((b) =>
          b.textContent.toLowerCase().includes(wanted.toLowerCase())
        );
        button?.click();
        return Boolean(button);
      }, label)
    );
  app.fill = (selector, value) =>
    app.run(
      (s, v) => {
        const input = document.querySelector(s);
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(input, v);
        input.dispatchEvent(new Event("input", { bubbles: true }));
      },
      selector,
      value
    );
  app.screenshot = async (label) => {
    if (!shots) return;
    fs.mkdirSync(shots, { recursive: true });
    const { data } = await app.call("Page.captureScreenshot");
    fs.writeFileSync(path.join(shots, `${label}.png`), Buffer.from(data, "base64"));
  };
  return app;
}

function assert(ok, message) {
  if (!ok) throw new Error(message);
  console.log(`ok   ${message}`);
}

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
  await host.screenshot("report");
  assert(true, "the host shows the report");
  await new Promise((resolve) => setTimeout(resolve, 5000));
  assert(outside.requests.length === 0, `the app asks nobody outside (${outside.requests})`);
}

function stopAll() {
  for (const app of apps) {
    try {
      if (process.platform === "win32") {
        spawn(String.raw`C:\Windows\System32\taskkill.exe`, ["/pid", String(app.process.pid), "/t", "/f"], { stdio: "ignore" });
      } else {
        process.kill(-app.process.pid, "SIGTERM");
      }
    } catch {
      // It has already ended.
    }
  }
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
    stopAll();
    setTimeout(() => {
      fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 });
      process.exit();
    }, 2000);
  });

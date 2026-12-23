"use strict";

// Starts packaged copies of the app and uses their windows over the Chrome DevTools protocol.

const { spawn } = require("node:child_process");
const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");
const { WebSocket } = require("ws");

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

/** Speaks the protocol over a port of this machine. */
async function overPort(app, port) {
  const pages = async () => {
    const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    return targets.filter((target) => target.type === "page");
  };
  const page = await waitFor(`the window of ${app.name}`, async () => {
    if (app.process.exitCode !== null) throw new Error(`exited with ${app.process.exitCode}`);
    return (await pages())[0];
  });
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => ws.once("open", resolve).once("error", reject));
  ws.on("message", (raw) => app.receive(JSON.parse(raw)));
  app.send = (message) => ws.send(JSON.stringify(message));
  app.pages = pages;
}

/** Speaks it over two pipes, which also works when the app is in another network namespace. */
async function overPipes(app) {
  const [toApp, fromApp] = [app.process.stdio[3], app.process.stdio[4]];
  let rest = Buffer.alloc(0);
  fromApp.on("data", (chunk) => {
    rest = Buffer.concat([rest, chunk]);
    for (let end; (end = rest.indexOf(0)) >= 0; rest = rest.subarray(end + 1)) {
      app.receive(JSON.parse(rest.subarray(0, end)));
    }
  });
  toApp.on("error", () => {});
  let sessionId;
  app.send = (message) => toApp.write(`${JSON.stringify({ ...message, sessionId })}\0`);
  app.pages = async () =>
    (await app.call("Target.getTargets")).targetInfos.filter((target) => target.type === "page");
  const page = await waitFor(`the window of ${app.name}`, async () => (await app.pages())[0]);
  sessionId = (await app.call("Target.attachToTarget", { targetId: page.targetId, flatten: true }))
    .sessionId;
}

/**
 * `command` is the program with its arguments. With `pipes` it may start with a wrapper such as
 * `ip netns exec <name>`.
 */
async function startApp(name, dataDir, command, { pipes = false, env = {} } = {}) {
  const port = pipes ? 0 : await freePort();
  const app = { name, log: "" };
  const [program, ...args] = [
    ...command,
    "--insecure-test-keystore",
    `--user-data-dir=${dataDir}`,
    pipes ? "--remote-debugging-pipe" : `--remote-debugging-port=${port}`,
  ];
  app.process = spawn(program, args, {
    stdio: ["ignore", "pipe", "pipe", ...(pipes ? ["pipe", "pipe"] : [])],
    detached: process.platform !== "win32",
    env: { ...process.env, ...env },
  });
  for (const stream of [app.process.stdout, app.process.stderr]) {
    stream.on("data", (data) => (app.log += data));
  }
  app.process.on("error", (error) => (app.log += error.message));
  apps.push(app);

  const waiting = new Map();
  let id = 0;
  app.receive = (reply) => {
    waiting.get(reply.id)?.(reply);
    waiting.delete(reply.id);
  };
  app.call = (method, params = {}) =>
    new Promise((resolve, reject) => {
      waiting.set(++id, (r) => (r.error ? reject(new Error(r.error.message)) : resolve(r.result)));
      app.send({ id, method, params });
    });
  await (pipes ? overPipes(app) : overPort(app, port));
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

function stopApps() {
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

module.exports = { assert, apps, freePort, startApp, stopApps, waitFor };

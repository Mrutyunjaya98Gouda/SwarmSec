#!/usr/bin/env node
"use strict";

const { spawn } = require("node:child_process");
const path = require("node:path");
const fs = require("node:fs");

const appRoot = path.resolve(__dirname, "..");
const pkg = JSON.parse(fs.readFileSync(path.join(appRoot, "package.json"), "utf8"));
const cliArgs = process.argv.slice(2);

if (cliArgs.includes("--version") || cliArgs.includes("-v")) {
  console.log(`${pkg.name}@${pkg.version}`);
  process.exit(0);
}

if (cliArgs.includes("--help") || cliArgs.includes("-h")) {
  console.log(
    [
      `${pkg.name} v${pkg.version}`,
      "",
      "Usage: swarmsec [options]",
      "",
      "Options:",
      "  --insecure-test-keystore   Opt in to unencrypted key storage if OS keychain",
      "                             (Electron safeStorage) is unavailable. Test data only.",
      "  -v, --version              Print package version and exit.",
      "  -h, --help                 Show this help message and exit.",
      "",
      "Other flags are forwarded to Electron.",
    ].join("\n")
  );
  process.exit(0);
}

const mainEntry = path.join(appRoot, "desktop", "dist-electron", "main", "index.cjs");

if (!fs.existsSync(mainEntry)) {
  console.error(
    "SwarmSec desktop build artifacts not found. Run `npm run build` in the package root first."
  );
  process.exit(1);
}

let electronBin;
try {
  electronBin = require("electron");
} catch (err) {
  console.error(
    "Failed to locate Electron binary:",
    err.message,
    "\nIf npm blocked Electron's install script, run: node node_modules/electron/install.js"
  );
  process.exit(1);
}

const childEnv = { ...process.env };
delete childEnv.ELECTRON_RUN_AS_NODE;

const args = [appRoot, ...cliArgs];
const child = spawn(electronBin, args, {
  stdio: "inherit",
  env: childEnv,
});

child.on("exit", (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
  } else {
    process.exit(code ?? 0);
  }
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    if (!child.killed) child.kill(sig);
  });
}

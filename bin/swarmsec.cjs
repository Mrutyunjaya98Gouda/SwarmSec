#!/usr/bin/env node
"use strict";

const { spawn } = require("node:child_process");
const path = require("node:path");
const fs = require("node:fs");

const appRoot = path.resolve(__dirname, "..");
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

const args = [appRoot, ...process.argv.slice(2)];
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

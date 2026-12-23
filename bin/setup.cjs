#!/usr/bin/env node
"use strict";

// Installs the locked packages, the Electron binary and both builds.
// npm 12 does not run install scripts by default, so Electron's download is a step of its own.

const { spawnSync } = require("node:child_process");
const path = require("node:path");

const appRoot = path.resolve(__dirname, "..");
const args = process.argv.slice(2);

if (args.includes("--help") || args.includes("-h")) {
  console.log(
    [
      "Usage: ./setup.sh [options]   (or: npm run setup -- [options])",
      "",
      "Options:",
      "  --start                    Launch SwarmSec when setup has finished.",
      "  --insecure-test-keystore   Forwarded to SwarmSec when used with --start.",
      "  -h, --help                 Show this help message and exit.",
    ].join("\n")
  );
  process.exit(0);
}

function run(label, command, commandArgs) {
  console.log(`\n==> ${label}`);
  const result = spawnSync(command, commandArgs, {
    cwd: appRoot,
    stdio: "inherit",
    // npm is a .cmd file on Windows, which Node only starts through a shell.
    shell: process.platform === "win32" && command === "npm",
  });
  if (result.error || result.status !== 0) {
    console.error(`Step failed: ${label}${result.error ? ` (${result.error.message})` : ""}`);
    process.exit(result.status || 1);
  }
}

run("Installing the locked npm packages", "npm", ["ci", "--ignore-scripts"]);
run("Downloading Electron", process.execPath, ["node_modules/electron/install.js"]);
run("Building the desktop app", "npm", ["run", "build"]);
run("Building the relay", "npm", ["run", "relay:build"]);

if (args.includes("--start")) {
  run("Starting SwarmSec", process.execPath, [
    "bin/swarmsec.cjs",
    ...args.filter((arg) => arg !== "--start"),
  ]);
} else {
  console.log("\nSetup complete. Start SwarmSec with: npm run start:built");
}

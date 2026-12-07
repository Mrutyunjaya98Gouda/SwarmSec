#!/usr/bin/env node
"use strict";

/**
 * SwarmSec single-command installer & builder.
 *
 * Cross-platform (Linux, macOS, Windows) setup script that handles npm 12's
 * default install-script blocking for Electron and automatically recovers if
 * Electron's `extract-zip` step exits silently on Node.js 26+.
 *
 * Usage:
 *   ./setup.sh                                 # Install & build only
 *   ./setup.sh --electron-only                 # Verify/repair Electron binary only
 *   ./setup.sh --start                         # Install, build, and launch SwarmSec
 *   ./setup.sh --start --insecure-test-keystore
 *   npm run setup                              # Cross-platform via npm
 */

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const appRoot = path.resolve(__dirname, "..");
const args = process.argv.slice(2);

if (args.includes("--help") || args.includes("-h")) {
  console.log(
    [
      "SwarmSec Setup Script",
      "",
      "Usage:",
      "  ./setup.sh [options]",
      "  npm run setup [-- options]",
      "",
      "What it runs:",
      "  1. npm ci",
      "  2. node node_modules/electron/install.js (with native unzip fallback if needed)",
      "  3. npm run build",
      "  4. npm run relay:build",
      "",
      "Options:",
      "  --electron-only            Install/verify/repair only the Electron binary.",
      "  --start                    Launch SwarmSec Desktop right after setup finishes.",
      "  --insecure-test-keystore   Forwarded to SwarmSec when used with --start.",
      "  -h, --help                 Show this help message and exit.",
    ].join("\n")
  );
  process.exit(0);
}

const electronOnly = args.includes("--electron-only");
const shouldStart = args.includes("--start");
const forwardArgs = args.filter((a) => a !== "--start" && a !== "--electron-only");

const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
const nodeCmd = process.execPath;

function runStep(label, command, cmdArgs, options = {}) {
  console.log(`\n==> ${label}`);
  const result = spawnSync(command, cmdArgs, {
    cwd: appRoot,
    stdio: "inherit",
    shell: process.platform === "win32" && command.endsWith(".cmd"),
    ...options,
  });
  if (result.error) {
    console.error(`Failed to run ${command}: ${result.error.message}`);
    process.exit(1);
  }
  if (result.status !== 0) {
    console.error(`Step failed with exit code ${result.status ?? 1}: ${label}`);
    process.exit(result.status ?? 1);
  }
}

function getElectronPlatformPath() {
  const platform = process.env.npm_config_platform || os.platform();
  switch (platform) {
    case "mas":
    case "darwin":
      return "Electron.app/Contents/MacOS/Electron";
    case "freebsd":
    case "openbsd":
    case "linux":
      return "electron";
    case "win32":
      return "electron.exe";
    default:
      throw new Error(`Unsupported Electron platform: ${platform}`);
  }
}

function isElectronReady(electronDir, platformPath) {
  const pathTxtFile = path.join(electronDir, "path.txt");
  const distDir = process.env.ELECTRON_OVERRIDE_DIST_PATH || path.join(electronDir, "dist");
  const binaryPath = path.join(distDir, platformPath);
  if (!fs.existsSync(pathTxtFile) || !fs.existsSync(binaryPath)) {
    return false;
  }
  try {
    return fs.readFileSync(pathTxtFile, "utf8").trim() === platformPath;
  } catch {
    return false;
  }
}

function extractArchiveNative(zipPath, distDir) {
  fs.rmSync(distDir, { recursive: true, force: true });
  fs.mkdirSync(distDir, { recursive: true });

  if (process.platform === "win32") {
    const tarRes = spawnSync("tar", ["-xf", zipPath, "-C", distDir], {
      cwd: appRoot,
      stdio: "inherit",
    });
    if (!tarRes.error && tarRes.status === 0) {
      return;
    }
    const escapedZip = zipPath.replace(/'/g, "''");
    const escapedDest = distDir.replace(/'/g, "''");
    runStep("Extracting Electron archive via PowerShell Expand-Archive", "powershell", [
      "-NoProfile",
      "-Command",
      `Expand-Archive -LiteralPath '${escapedZip}' -DestinationPath '${escapedDest}' -Force`,
    ]);
    return;
  }

  const unzipRes = spawnSync("unzip", ["-oq", zipPath, "-d", distDir], {
    cwd: appRoot,
    stdio: "inherit",
  });
  if (unzipRes.error || unzipRes.status !== 0) {
    const detail = unzipRes.error ? unzipRes.error.message : `exit code ${unzipRes.status ?? 1}`;
    throw new Error(
      `Failed to extract Electron zip with 'unzip' (${detail}). Ensure 'unzip' is installed and re-run setup.`
    );
  }
}

async function ensureElectronBinary() {
  const electronDir = path.join(appRoot, "node_modules", "electron");
  const electronInstallScript = path.join(electronDir, "install.js");
  if (!fs.existsSync(electronInstallScript)) {
    console.error("Expected node_modules/electron/install.js after npm ci, but it was not found.");
    process.exit(1);
  }

  const platformPath = getElectronPlatformPath();
  if (isElectronReady(electronDir, platformPath)) {
    console.log("\n==> [2/4] Electron binary already verified");
    return;
  }

  runStep("[2/4] Downloading Electron binary", nodeCmd, [electronInstallScript]);

  if (!isElectronReady(electronDir, platformPath)) {
    console.log(
      "\nElectron postinstall exited without extracting binary (known Node 26 extract-zip issue). Extracting via native unzip fallback..."
    );

    const { downloadArtifact } = require(path.join(appRoot, "node_modules", "@electron", "get"));
    const { version } = require(path.join(electronDir, "package.json"));
    const useRemoteChecksums = Boolean(
      process.env.electron_use_remote_checksums ?? process.env.npm_config_electron_use_remote_checksums
    );
    const checksums = useRemoteChecksums
      ? undefined
      : require(path.join(electronDir, "checksums.json"));

    const zipPath = await downloadArtifact({
      version,
      artifactName: "electron",
      force: process.env.force_no_cache === "true",
      cacheRoot: process.env.electron_config_cache,
      checksums,
      platform: process.env.npm_config_platform || process.platform,
      arch: process.env.npm_config_arch || process.arch,
    });

    const distDir = process.env.ELECTRON_OVERRIDE_DIST_PATH || path.join(electronDir, "dist");
    extractArchiveNative(zipPath, distDir);

    const extractedTypeDef = path.join(distDir, "electron.d.ts");
    const targetTypeDef = path.join(electronDir, "electron.d.ts");
    if (fs.existsSync(extractedTypeDef)) {
      fs.renameSync(extractedTypeDef, targetTypeDef);
    }

    fs.writeFileSync(path.join(electronDir, "path.txt"), platformPath, "utf8");

    if (process.platform !== "win32") {
      const binPath = path.join(distDir, platformPath);
      if (fs.existsSync(binPath)) {
        fs.chmodSync(binPath, 0o755);
      }
    }
  }

  if (!isElectronReady(electronDir, platformPath)) {
    console.error("Electron binary extraction completed, but binary verification failed.");
    process.exit(1);
  }

  const resolvedElectron = require(electronDir);
  if (!resolvedElectron || !fs.existsSync(resolvedElectron)) {
    console.error(`Electron module resolved to missing binary: ${resolvedElectron}`);
    process.exit(1);
  }
  console.log(`Electron binary verified: ${resolvedElectron}`);
}

async function main() {
  console.log(`SwarmSec project directory: ${appRoot}`);

  if (electronOnly) {
    await ensureElectronBinary();
    console.log("\nElectron binary verification/repair complete!");
    return;
  }

  // 1. Install locked npm packages
  runStep("[1/4] Installing locked npm packages (npm ci)", npmCmd, ["ci"]);

  // 2. Download & verify the Electron binary (handles npm 12 script block & Node 26 extract-zip)
  await ensureElectronBinary();

  // 3. Build the Electron desktop app
  runStep("[3/4] Building SwarmSec Desktop app", npmCmd, ["run", "build"]);

  // 4. Build the standalone relay server
  runStep("[4/4] Building standalone relay server", npmCmd, ["run", "relay:build"]);

  console.log("\nSetup complete!");

  if (shouldStart) {
    runStep("Launching SwarmSec Desktop", nodeCmd, [
      path.join(appRoot, "bin", "swarmsec.cjs"),
      ...forwardArgs,
    ]);
  } else {
    console.log("Launch SwarmSec Desktop with:");
    console.log("  npm run start:built");
    console.log("  (or if no OS keyring is unlocked: node bin/swarmsec.cjs --insecure-test-keystore)");
  }
}

main().catch((err) => {
  console.error("Setup failed:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});

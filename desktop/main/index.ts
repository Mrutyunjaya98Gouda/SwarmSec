/**
 * Electron Main Process Entrypoint.
 *
 * Security hardening:
 * - contextIsolation: true, sandbox: true, nodeIntegration: false, webSecurity: true
 * - Strict Content-Security-Policy header injected on all responses
 * - Blocks navigation away from the local app origin and denies all popup windows
 * - Cleanly shuts down LAN sockets and SQLite database handles on quit
 */

import path from "node:path";
import { app, BrowserWindow, safeStorage, session } from "electron";
import { SwarmSecDatabase } from "./database";
import { registerIpcHandlers, type SessionRuntime } from "./ipc";
import { IdentityKeyStore, KeyStoreUnavailableError } from "./keyStore";
import { createLogger } from "./logger";

// Gather real LAN IPv4 ICE candidates on Wi-Fi networks where mDNS (.local) multicast is blocked.
app.commandLine.appendSwitch("disable-features", "WebRtcHideLocalIpsWithMdns");

const logger = createLogger("Main");

let mainWindow: BrowserWindow | null = null;
let database: SwarmSecDatabase | null = null;
let runtime: SessionRuntime | null = null;

function applyStrictCsp(): void {
  const isDev = Boolean(process.env.SWARMSEC_DEV_URL);
  const csp = isDev
    ? "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: blob:; connect-src 'self' ws: wss: http://localhost:5179;"
    : "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: blob:; connect-src 'self' ws: wss:;";

  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    callback({
      responseHeaders: {
        ...details.responseHeaders,
        "Content-Security-Policy": [csp],
      },
    });
  });

  // Deny unnecessary OS/device permissions (camera, microphone, geolocation, etc.)
  session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => {
    callback(false);
  });
}

function createWindow(): BrowserWindow {
  const preloadPath = path.join(__dirname, "preload.cjs");

  const win = new BrowserWindow({
    width: 1360,
    height: 860,
    minWidth: 1024,
    minHeight: 680,
    backgroundColor: "#050505",
    title: "SwarmSec — Real-Time P2P Threat Intelligence Mesh",
    webPreferences: {
      preload: preloadPath,
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
      spellcheck: false,
    },
  });

  // Restrict external navigation & popups
  win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  win.webContents.on("will-navigate", (event, targetUrl) => {
    const devUrl = process.env.SWARMSEC_DEV_URL;
    if (devUrl && targetUrl.startsWith(devUrl)) return;
    if (targetUrl.startsWith("file://")) return;
    event.preventDefault();
    logger.warn("Blocked external navigation attempt", { url: targetUrl });
  });

  if (process.env.SWARMSEC_DEV_URL) {
    void win.loadURL(process.env.SWARMSEC_DEV_URL);
  } else {
    const indexHtml = path.resolve(__dirname, "..", "..", "dist", "index.html");
    void win.loadFile(indexHtml);
  }

  win.on("closed", () => {
    mainWindow = null;
  });

  return win;
}

app.whenReady().then(async () => {
  applyStrictCsp();

  const allowInsecurePlaintext =
    process.argv.includes("--insecure-test-keystore") ||
    process.env.SWARMSEC_INSECURE_TEST_KEYSTORE === "1";

  const dataDir = path.join(app.getPath("userData"), "swarmsec-data");
  let keyStore: IdentityKeyStore | null = null;
  let keystoreError: string | undefined;
  try {
    keyStore = new IdentityKeyStore(dataDir, {
      safeStorage,
      allowInsecurePlaintext,
    });
  } catch (err) {
    if (err instanceof KeyStoreUnavailableError) {
      keystoreError = err.message;
      logger.error("Fail-closed keystore initialization aborted", { error: keystoreError });
    } else {
      throw err;
    }
  }

  database = await SwarmSecDatabase.open(dataDir);

  runtime = registerIpcHandlers({
    getWindow: () => mainWindow,
    keyStore,
    keystoreError,
    database,
  });

  mainWindow = createWindow();
  if (keyStore) {
    logger.info("SwarmSec Desktop initialized", {
      peerId: keyStore.getSummary().peerId,
      storageMode: keyStore.getSummary().storageMode,
    });
  }

  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      mainWindow = createWindow();
    }
  });
}).catch((err: unknown) => {
  logger.error("Fatal error during SwarmSec startup", {
    error: err instanceof Error ? err.stack ?? err.message : String(err),
  });
  app.exit(1);
});

let shuttingDown = false;
async function gracefulShutdown(): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;
  try {
    await runtime?.shutdown();
  } catch (err) {
    logger.error("Error shutting down session runtime", {
      error: err instanceof Error ? err.message : String(err),
    });
  }
  try {
    database?.close();
  } catch {
    // ignore
  }
  app.exit(0);
}

app.on("before-quit", (event) => {
  if (shuttingDown) return;
  event.preventDefault();
  void gracefulShutdown();
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") {
    app.quit();
  }
});

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    void gracefulShutdown();
  });
}

/** Electron main process: opens the window, starts the services and closes them again. */

import path from "node:path";
import tls from "node:tls";
import { app, BrowserWindow, dialog, protocol, safeStorage, session } from "electron";
import { APP_SCHEME, APP_URL, isAppPage, serveAppFile } from "./appWindow";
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

// Only a source checkout may load the page from Vite. An installed app ignores the variable.
const devUrl = app.isPackaged ? undefined : process.env.SWARMSEC_DEV_URL;

protocol.registerSchemesAsPrivileged([
  { scheme: APP_SCHEME, privileges: { standard: true, secure: true } },
]);

function restrictSession(): void {
  // Otherwise the app downloads a dictionary from Google, even with "spellcheck: false" below.
  session.defaultSession.setSpellCheckerEnabled(false);
  session.defaultSession.setSpellCheckerLanguages([]);

  const root = path.resolve(__dirname, "..", "..", "dist");
  protocol.handle(APP_SCHEME, (request) => serveAppFile(root, request.url));

  // The page may write to the clipboard for its copy buttons, and nothing else.
  const allowed = (permission: string, url: string) =>
    permission === "clipboard-sanitized-write" && isAppPage(url, devUrl);
  session.defaultSession.setPermissionRequestHandler((_contents, permission, callback, details) =>
    callback(allowed(permission, details.requestingUrl))
  );
  session.defaultSession.setPermissionCheckHandler((_contents, permission, origin) =>
    allowed(permission, origin.endsWith("/") ? origin : `${origin}/`)
  );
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

  win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  win.webContents.on("will-attach-webview", (event) => event.preventDefault());
  win.webContents.on("will-frame-navigate", (event) => {
    if (event.isMainFrame && isAppPage(event.url, devUrl)) return;
    event.preventDefault();
    logger.warn("Blocked navigation", { url: event.url });
  });

  void win.loadURL(devUrl ?? APP_URL);

  win.on("closed", () => {
    mainWindow = null;
  });

  return win;
}

/** Without a keyring, Chromium on Linux "encrypts" with a password that is in its source code. */
function hasRealKeyring(): boolean {
  return process.platform !== "linux" || safeStorage.getSelectedStorageBackend() !== "basic_text";
}

/** So that a relay or registrar can have a certificate from the organization's own authority. */
function trustSystemCertificates(): void {
  tls.setDefaultCACertificates([
    ...tls.getCACertificates("default"),
    ...tls.getCACertificates("system"),
  ]);
}

app.whenReady().then(async () => {
  trustSystemCertificates();
  restrictSession();

  const allowInsecurePlaintext =
    process.argv.includes("--insecure-test-keystore") ||
    process.env.SWARMSEC_INSECURE_TEST_KEYSTORE === "1";

  const dataDir = path.join(app.getPath("userData"), "swarmsec-data");
  let keyStore: IdentityKeyStore | null = null;
  let keystoreError: string | undefined;
  try {
    keyStore = new IdentityKeyStore(dataDir, {
      safeStorage: hasRealKeyring() ? safeStorage : undefined,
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
    isTrustedSender: (frame) => frame?.parent === null && isAppPage(frame.url, devUrl),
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
  dialog.showErrorBox("SwarmSec can't start", err instanceof Error ? err.message : String(err));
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

import path from "node:path";
import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@shared": path.resolve(__dirname, "shared"),
      "@renderer": path.resolve(__dirname, "renderer/src"),
    },
  },
  test: {
    globals: true,
    environment: "node",
    include: ["desktop/tests/**/*.test.{ts,tsx}"],
    setupFiles: ["desktop/tests/setup.ts"],
    testTimeout: 15000,
    coverage: {
      provider: "v8",
      reporter: ["text"],
      include: ["desktop/{main,shared}/**", "desktop/renderer/src/lib/**", "relay/src/**"],
      // Files that decide who and what is trusted, that read what others send, or that keep data.
      // index.ts, ipc.ts, preload.ts and the window are tested in the packaged app instead
      // (scripts/smoke-packaged.cjs and scripts/network-test).
      thresholds: Object.fromEntries(
        [
          "desktop/main/{appWindow,database,e2ee,inbox,keyStore,lanClient,messages,registrarClient}.ts",
          "desktop/main/{registrarCrypto,registrarLog,relayClient,relayHost,signalingServer,tlsCert}.ts",
          "desktop/shared/{canonicalize,identity,protocol,redaction,registrar,relayProtocol,reports,trust}.ts",
          "desktop/renderer/src/lib/historySync.ts",
          "relay/src/{protocol,server}.ts",
        ].map((files) => [files, { branches: 85, perFile: true }])
      ),
    },
  },
});

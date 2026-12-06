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
  },
});

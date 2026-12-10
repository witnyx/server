/// <reference types="vitest/config" />
import { fileURLToPath } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import { tanstackRouter } from "@tanstack/router-plugin/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

/**
 * For `pnpm --dir web run dev`: the application on port 8080, started with
 * witnyx.web.base-url=http://localhost:5173, so the sign-in comes back through this server.
 */
const server = "http://localhost:8080";

export default defineConfig({
  // The route generator reads tsr.config.json, which `tsr generate` and the check use too.
  plugins: [tanstackRouter(), react(), tailwindcss()],
  resolve: {
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
  },
  server: {
    proxy: {
      "/api": server,
      "/oauth2": server,
      "/login": server,
      "/logout": server,
      "/legal": server,
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // dist/.vite/license.md: the bundled packages and their licence texts, which scripts/notice.sh puts in the
    // image's NOTICE (the bundle is minified, so their notices travel in that file).
    license: true,
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    unstubGlobals: true,
  },
});

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import react from "@vitejs/plugin-react";
import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";

/** The CSP `vite dev` serves: HMR needs inline scripts and styles and a websocket. */
export function relaxCspForDev(html: string): string {
  return html.replace(/(http-equiv="Content-Security-Policy"\s+content=")([^"]*)"/, (_m, head) =>
    [
      `${String(head)}default-src 'none'`,
      "script-src 'self' 'unsafe-inline'",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' blob:",
      "font-src 'self'",
      "connect-src 'self' ws:",
      "manifest-src 'self'",
      "worker-src 'self'",
      "object-src 'none'",
      "frame-src 'self'",
      "base-uri 'none'",
      `form-action 'self'"`,
    ].join("; "),
  );
}

/** Dev server only: relaxed CSP, and the MSW worker served from node_modules. */
function devServer(): Plugin {
  return {
    name: "vibesoar-dev-server",
    apply: "serve",
    transformIndexHtml: relaxCspForDev,
    configureServer(server) {
      const workerFile = fileURLToPath(
        new URL("./node_modules/msw/lib/mockServiceWorker.js", import.meta.url),
      );
      server.middlewares.use("/mockServiceWorker.js", (_req, res) => {
        res.setHeader("Content-Type", "text/javascript");
        res.end(readFileSync(workerFile));
      });
    },
  };
}

/** Used when VITE_API_MOCKS=false; otherwise MSW answers /api in the browser. */
const API_PROXY = { "/api": "http://127.0.0.1:8000" };

/** No data: URIs: the CSP allows only same-origin fonts and images. */
const NEVER_INLINE_ASSETS = 0;

/**
 * Several worktrees run the suite at once on one machine; the defaults (5 s per test,
 * 1 s per findBy) made correct tests time out under that load.
 */
const TEST_TIMEOUT_MS = 20_000;

/**
 * contracts-ts declares "sideEffects": false, so the unused createMockHandlers export, and
 * with it MSW and the demo fixtures, is dropped from the production build (asserted in
 * dist.test.ts).
 */
export default defineConfig({
  plugins: [react(), devServer()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: API_PROXY,
  },
  preview: { host: "127.0.0.1", port: 4173, strictPort: true },
  build: {
    assetsInlineLimit: NEVER_INLINE_ASSETS,
    sourcemap: false,
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/shell/test/setup.ts"],
    testTimeout: TEST_TIMEOUT_MS,
    css: { modules: { classNameStrategy: "non-scoped" } },
  },
});

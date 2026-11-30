import { afterAll, afterEach, beforeAll } from "vitest";

import { forgetList } from "../browse";
import { forgetGroupFlags } from "../sidebarState";
import { server, TEST_ORIGIN } from "./server";

/** Node's fetch has no base URL; the browser resolves relative URLs against the page. */
function resolveFetchAgainstThePage(): void {
  const nodeFetch = globalThis.fetch;
  globalThis.fetch = (input, init) =>
    nodeFetch(typeof input === "string" ? new URL(input, window.location.href) : input, init);
}

/** jsdom does not implement scrolling; the router's scroll handling calls it. */
function stubScrolling(): void {
  window.scrollTo = () => undefined;
}

/** findBy/waitFor wait up to 5 s instead of 1 s: same assertions, less flake under load. */
const ASYNC_UTIL_TIMEOUT_MS = 5000;

/** Vitest setup for the whole web app (configured in vite.config.ts). */
async function setUpJsdom(): Promise<void> {
  if (window.location.origin !== TEST_ORIGIN) {
    throw new Error(`jsdom origin ${window.location.origin} differs from ${TEST_ORIGIN}`);
  }

  resolveFetchAgainstThePage();
  stubScrolling();

  const { cleanup, configure } = await import("@testing-library/react");
  configure({ asyncUtilTimeout: ASYNC_UTIL_TIMEOUT_MS });

  beforeAll(() => {
    server.listen({ onUnhandledFrame: "error" });
  });
  afterEach(() => {
    cleanup();
    server.resetHandlers();
    window.localStorage.clear();
    forgetList();
    forgetGroupFlags();
    delete document.documentElement.dataset.theme;
  });
  afterAll(() => {
    server.close();
  });
}

if (typeof window !== "undefined") await setUpJsdom();

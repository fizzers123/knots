import { defineConfig, devices } from "@playwright/test";

import { WEB_URL } from "./src/env";

const REPORTS = "../reports/e2e";

/** Revocation is checked for up to 75 s; everything else is far quicker. */
const TEST_TIMEOUT_MS = 120_000;

/**
 * Playwright against the full stack (`make docker-up` plus `uv run vs-db seed demo`).
 * The demo is one shared world (one incident, one audit chain), so the files run in
 * order in one worker: 01 walks the demo script, 02 holds the negative tests and 03
 * verifies the audit chain the run produced.
 */
export default defineConfig({
  testDir: "./tests",
  outputDir: `${REPORTS}/test-results`,
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env["CI"],
  retries: 0,
  timeout: TEST_TIMEOUT_MS,
  expect: { timeout: 10_000 },
  globalSetup: "./src/global-setup.ts",
  reporter: [
    ["list"],
    ["junit", { outputFile: `${REPORTS}/junit.xml` }],
    ["html", { outputFolder: `${REPORTS}/html`, open: "never" }],
  ],
  use: {
    ...devices["Desktop Chrome"],
    baseURL: WEB_URL,
    locale: "en-US",
    timezoneId: "Europe/Zurich",
    actionTimeout: 10_000,
    navigationTimeout: 20_000,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
});

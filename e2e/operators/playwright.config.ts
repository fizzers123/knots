import { defineConfig, devices } from "@playwright/test";

import { WEB_URL } from "../src/env";

const REPORTS = "../../reports/operators";

/**
 * The Playwright operators (LV-022): not tests of the product but the demo people working
 * the live world through the UI. One worker, no retries (a mutating step is never
 * repeated blindly), long timeouts: a whole demo-play is one "test".
 */
export default defineConfig({
  testDir: ".",
  testMatch: /.*\.op\.ts$/,
  outputDir: `${REPORTS}/test-results`,
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 60 * 60_000,
  expect: { timeout: 15_000 },
  reporter: [["list"]],
  use: {
    ...devices["Desktop Chrome"],
    baseURL: WEB_URL,
    locale: "en-US",
    timezoneId: "Europe/Zurich",
    actionTimeout: 15_000,
    navigationTimeout: 30_000,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
});

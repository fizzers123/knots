import { readdirSync } from "node:fs";
import { resolve } from "node:path";

import { defineConfig } from "@playwright/test";

import base from "../playwright.config";

const E2E = resolve(import.meta.dirname, "..");
const TESTS = resolve(E2E, "tests");
const REPORTS = resolve(E2E, "../reports/e2e");

const ORDERS = ["normal", "reverse"] as const;
type Order = (typeof ORDERS)[number];

function order(): Order {
  const given = process.env["E2E_ORDER"] ?? "reverse";
  const known = ORDERS.find((o) => o === given);
  if (known === undefined) throw new Error(`E2E_ORDER must be one of ${ORDERS.join(", ")}`);
  return known;
}

/** The spec files in name order (the order of playwright.config.ts). */
export function specFiles(): string[] {
  return readdirSync(TESTS)
    .filter((file) => file.endsWith(".spec.ts"))
    .sort();
}

const files = order() === "reverse" ? specFiles().reverse() : specFiles();

/**
 * The suite in another order (FT-003): every spec sets up what it needs, so the files pass
 * in any order. `playwright.config.ts` runs them in name order; this config runs them in
 * the order of E2E_ORDER, one project per file, one after another in the one worker:
 *
 *   E2E_ORDER=reverse  the last file first (the default here)
 *   E2E_ORDER=normal   name order, as playwright.config.ts
 *
 *   pnpm --filter @vibesoar/e2e exec playwright test -c src/order.config.ts
 *
 * A failed file never skips the next one (the projects have no dependencies). Reports go
 * where playwright.config.ts puts them (`reports/e2e/`).
 */
export default defineConfig({
  ...base,
  testDir: TESTS,
  outputDir: `${REPORTS}/test-results`,
  globalSetup: resolve(E2E, "src/global-setup.ts"),
  reporter: [
    ["list"],
    ["junit", { outputFile: `${REPORTS}/junit.xml` }],
    ["html", { outputFolder: `${REPORTS}/html`, open: "never" }],
  ],
  projects: files.map((file) => ({ name: file.replace(/\.spec\.ts$/, ""), testMatch: file })),
});

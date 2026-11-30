import { chromium } from "@playwright/test";

import { API_URL, KEYCLOAK_URL, WEB_URL } from "./env";
import { clearSessionCache, person } from "./people";

const WAIT_MS = 120_000;
const INCIDENT = "SEC-INC-48213";
const SECTIONS = 7;

async function waitFor(name: string, url: string): Promise<void> {
  const until = Date.now() + WAIT_MS;
  let last = "no answer";
  while (Date.now() < until) {
    try {
      const response = await fetch(url);
      if (response.ok) return;
      last = `HTTP ${response.status}`;
    } catch (error) {
      last = error instanceof Error ? error.message : String(error);
    }
    await new Promise((done) => setTimeout(done, 1000));
  }
  throw new Error(`${name} is not ready at ${url} (${last}). Start the stack first.`);
}

/**
 * The worker enriches seeded tickets in its periodic sweep (about once a minute), not when
 * the seed writes them. Right after a fresh seed the sections do not exist yet, so wait
 * until every section of the incident has an answer. The tests still check the content.
 * It signs rkeller in once; the tests reuse the cached session.
 */
async function waitForEnrichment(): Promise<void> {
  const browser = await chromium.launch();
  try {
    const { context } = await person(browser, "rkeller");
    const url = `${API_URL}/api/v1/tickets/${INCIDENT}/context`;
    const until = Date.now() + WAIT_MS;
    let last = "no answer";
    while (Date.now() < until) {
      const response = await context.request.get(url);
      if (response.ok()) {
        const sections = (await response.json()) as { status: string }[];
        const answered = sections.filter((s) => s.status !== "pending").length;
        if (answered >= SECTIONS) return;
        last = `${answered} of ${SECTIONS} sections answered`;
      } else {
        last = `HTTP ${response.status()}`;
      }
      await new Promise((done) => setTimeout(done, 2000));
    }
    throw new Error(`${INCIDENT} is not enriched (${last}). Did the worker start?`);
  } finally {
    await browser.close();
  }
}

/**
 * Before the run: the stack answers, the realm is imported and the seeded incident is
 * enriched. Clears the session cache, so every run signs in through Keycloak again.
 */
export default async function globalSetup(): Promise<void> {
  if (!process.env["E2E_KEEP_SESSIONS"]) clearSessionCache();
  await waitFor("API", `${API_URL}/readyz`);
  await waitFor("web app", WEB_URL);
  await waitFor(
    "Keycloak realm",
    `${KEYCLOAK_URL}/realms/vibesoar/.well-known/openid-configuration`,
  );
  await waitForEnrichment();
}

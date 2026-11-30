import { createMockHandlers } from "@vibesoar/contracts-ts";
import { setupServer } from "msw/node";

/** jsdom's origin; the app only ever calls relative /api/v1 URLs. */
export const TEST_ORIGIN = "http://localhost:3000";

export function apiUrl(path: string): string {
  return `${TEST_ORIGIN}/api/v1${path}`;
}

/**
 * Shared MSW server for jsdom tests: every operation answers with the contract's demo
 * fixtures. Override per test with `server.use(http.get(apiUrl("/search"), ...))`.
 */
export const server = setupServer(...createMockHandlers({}, TEST_ORIGIN));

/** Every URL requested during the test run, for the "no external host" checks. */
export const requestedUrls: string[] = [];
server.events.on("request:start", ({ request }) => {
  requestedUrls.push(request.url);
});

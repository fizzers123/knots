import { operations } from "@vibesoar/contracts-ts";
import { fireEvent, screen } from "@testing-library/react";
import { http, HttpResponse, type JsonBodyType } from "msw";

import { apiUrl, requestedUrls, server, TEST_ORIGIN } from "../../shell/test/server";

/**
 * The demo victim: Finance, portal only (ADR 0012). Every person, entitlement, host and zone
 * of the portal's test helpers is fictional (Example Privatbank AG).
 */
export const JMEIER = { id: "jmeier", displayName: "J. Meier", roles: ["employee"] };

/** Text the server puts in `message`; the UI must never show it. */
export const SERVER_TEXT = "Server internal wording 7f3a";

/** The people who report to J. Meier in the tests (`getMe.directReports`). */
export const REPORTS = [
  { id: "tmeyer", displayName: "Tim Meyer" },
  { id: "pmuster", displayName: "Paula Muster" },
];

export function serveMe(
  user: { id: string; displayName: string; roles: string[] } = JMEIER,
  directReports: readonly { id: string; displayName: string }[] = REPORTS,
) {
  const me = operations["getMe"]?.response as Record<string, unknown>;
  server.use(
    http.get(apiUrl("/me"), () =>
      HttpResponse.json({ ...me, user: { ...user, groupIds: [] }, directReports }),
    ),
  );
}

export function myRequest(fields: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    ticketId: "SEC-RPT-50120",
    type: "security_report",
    title: "Phishing mail reported by J. Meier",
    state: "triage",
    createdAt: "2026-10-27T07:31:00Z",
    updatedAt: "2026-10-27T07:31:00Z",
    closedAt: null,
    outcome: null,
    reportOutcome: null,
    ...fields,
  };
}

export function apiError(code: string, details?: Record<string, unknown>) {
  return { code, message: SERVER_TEXT, ...(details === undefined ? {} : { details }) };
}

/** Answers `POST path` with `body` (status `status`) and records every request body. */
export function capture(path: string, status: number, body: JsonBodyType) {
  const bodies: unknown[] = [];
  server.use(
    http.post(apiUrl(path), async ({ request }) => {
      const text = await request.text();
      bodies.push(text === "" ? undefined : JSON.parse(text));
      return HttpResponse.json(body, { status });
    }),
  );
  return bodies;
}

/** Paths (without `/api/v1`) requested since `from` (an index into `requestedUrls`). */
export function requestedPaths(from: number): string[] {
  return requestedUrls
    .slice(from)
    .map((url) => new URL(url, TEST_ORIGIN).pathname.replace(/^\/api\/v1/, ""));
}

export function markRequests(): number {
  return requestedUrls.length;
}

/** Date and time inputs: set the value in one go, as a browser picker does. */
export function setValue(label: string | RegExp, value: string): void {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

/** `yyyy-mm-dd` of the local day `days` from today. */
export function dayFromToday(days: number): string {
  const date = new Date();
  date.setDate(date.getDate() + days);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

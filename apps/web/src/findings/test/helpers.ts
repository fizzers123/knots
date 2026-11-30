import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type JsonBodyType } from "msw";
import { vi } from "vitest";

import { apiUrl, server } from "../../shell/test/server";

/**
 * Test helpers shared by the KN-026 view tests: the caller, a work item of a given type
 * and request capture. Every person, host and domain is fictional.
 *
 * A fixed clock for due and expiry clocks; only Date and intervals are faked.
 */
export const NOW = "2026-10-30T05:00:00Z";

/** Typing whole forms is slow on a loaded machine; the default 5 s is too tight. */
export const FORM_TYPING_TIMEOUT_MS = 20_000;

export function useFixedClock(): void {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"] });
  vi.setSystemTime(new Date(NOW));
}

export function serveMe(roles: string[], groupIds: string[] = ["soc-l2"], id = "rkeller"): void {
  const me = operations["getMe"]?.response as { user: Record<string, unknown> };
  server.use(
    http.get(apiUrl("/me"), () =>
      HttpResponse.json({ ...me, user: { ...me.user, id, roles, groupIds } }),
    ),
  );
}

export interface TicketFields {
  id: string;
  type: string;
  title: string;
  state: string;
  priority?: string;
  classification?: string;
  assignmentGroupId?: string;
  parentId?: string | null;
  dueAt?: string | null;
}

export function workItem(fields: TicketFields): Record<string, unknown> {
  return {
    descriptionMd: "",
    priority: "medium",
    classification: "internal",
    cidFields: [],
    assignmentGroupId: "soc-l2",
    assigneeId: null,
    requesterId: "jmeier",
    parentId: null,
    createdAt: "2026-10-27T07:42:00Z",
    updatedAt: "2026-10-27T08:05:00Z",
    slaPolicyId: null,
    sla: [],
    ...fields,
  };
}

export function serveTicket(fields: TicketFields): void {
  server.use(http.get(apiUrl(`/tickets/${fields.id}`), () => HttpResponse.json(workItem(fields))));
}

/** Answers `method path` with `body` (status `status`) and records every request body. */
export function capture(
  method: "post" | "patch",
  path: string,
  status: number,
  body: JsonBodyType,
): { bodies: unknown[]; count: () => number } {
  const bodies: unknown[] = [];
  server.use(
    http[method](apiUrl(path), async ({ request }) => {
      const text = await request.text();
      bodies.push(text === "" ? undefined : JSON.parse(text));
      return HttpResponse.json(body, { status });
    }),
  );
  return { bodies, count: () => bodies.length };
}

export function apiError(code: string, message: string, details?: Record<string, unknown>) {
  return { code, message, ...(details === undefined ? {} : { details }) };
}

import { http, HttpResponse, type JsonBodyType } from "msw";

import type { Queue } from "../../shell/queries";
import { apiUrl, server } from "../../shell/test/server";
import type { Session, Team, Ticket, User } from "../queries";
import { summariseSla } from "../sla";

/** Test data and MSW helpers for the queue views use fictional demo people only. */
export const ANALYST: User = {
  id: "rkeller",
  displayName: "R. Keller",
  roles: ["analyst_l2"],
  groupIds: ["soc-l2"],
};

export const APPROVER: User = {
  id: "msteiner",
  displayName: "M. Steiner",
  roles: ["approver"],
  groupIds: ["network-security"],
};

export const AUDITOR: User = {
  id: "auditor1",
  displayName: "Auditor One",
  roles: ["auditor"],
  groupIds: ["soc-l2"],
};

export function session(user: User): Session {
  return {
    user,
    expiresAt: "2026-10-27T09:30:00Z",
    idleExpiresAt: "2026-10-27T08:05:00Z",
    stepUpAt: null,
  };
}

export const QUEUES: Queue[] = [
  { id: "mine", name: "Assigned to me", kind: "assigned_to_me", capability: null, count: 2 },
  { id: "approvals", name: "My approvals", kind: "approvals", capability: null, count: 1 },
  {
    id: "soc-l2",
    name: "SOC L2",
    kind: "group",
    capability: "detection",
    topic: "detection_response",
    count: 7,
  },
  {
    id: "network-security",
    name: "Network Security",
    kind: "group",
    capability: "firewall_policy",
    groupId: "network-security",
    topic: "network_firewall",
    count: 3,
  },
];

/** A ticket far from any SLA deadline unless `sla` says otherwise. */
export function ticket(overrides: Partial<Ticket> & Pick<Ticket, "id" | "type">): Ticket {
  return {
    title: `Title of ${overrides.id}`,
    descriptionMd: "",
    state: "open",
    priority: "medium",
    classification: "internal",
    cidFields: [],
    assignmentGroupId: "soc-l2",
    assigneeId: null,
    requesterId: null,
    createdBy: null,
    parentId: null,
    createdAt: "2026-10-27T07:42:00Z",
    updatedAt: null,
    closedAt: null,
    dueAt: null,
    source: null,
    serviceIds: [],
    watching: false,
    mayWatch: false,
    slaPolicyId: null,
    sla: [],
    ...overrides,
  };
}

export const INCIDENT = ticket({
  id: "SEC-INC-48213",
  type: "incident",
  title: "Malware contained on LAPTOP-ZH-0412",
  state: "contained",
  priority: "high",
  classification: "confidential",
  assigneeId: "rkeller",
  updatedAt: "2026-10-27T08:05:00Z",
  sla: [{ name: "containment", dueAt: "2026-10-27T08:05:00Z", metAt: null, breached: true }],
});

export const UNASSIGNED_INCIDENT = ticket({
  id: "SEC-INC-48220",
  type: "incident",
  title: "Impossible travel for a Finance user",
  state: "new",
  priority: "critical",
  sla: [{ name: "response", dueAt: "2099-01-01T08:00:00Z", metAt: null, breached: false }],
});

export const FIREWALL_REQUEST = ticket({
  id: "FW-REQ-31555",
  type: "firewall_request",
  title: "Open HTTPS from Srv-Finance to the reporting host",
  state: "waiting_for_approval",
  assignmentGroupId: "network-security",
  requesterId: "rhuber",
  createdBy: "rhuber",
  sla: [
    {
      name: "approval",
      dueAt: "2026-01-01T08:00:00Z",
      metAt: "2026-01-01T07:00:00Z",
      breached: false,
    },
  ],
});

/** A task closed yesterday: only listed under Closed and All. */
export const CLOSED_TASK = ticket({
  id: "SEC-VUL-20417",
  type: "vulnerability",
  title: "7-Zip below 24.07 on Finance clients",
  state: "closed",
  priority: "low",
  updatedAt: "2026-10-26T16:00:00Z",
  closedAt: "2026-10-26T16:00:00Z",
  dueAt: "2026-10-30T17:00:00Z",
});

export const TEAMS: Team[] = [
  {
    id: "soc-l2",
    name: "SOC L2",
    capability: "detection",
    topic: "detection_response",
    members: ["avogel", "rkeller"],
  },
  {
    id: "network-security",
    name: "Network Security",
    capability: "firewall_policy",
    topic: "network_firewall",
    members: ["msteiner", "rhuber"],
  },
];

const PRIORITY_RANK: Record<string, number> = { low: 0, medium: 1, high: 2, critical: 3 };

type SortValue = string | number | null;

/** The earliest due time of the open clocks (`metAt` null), like the API. */
function earliestOpenDue(item: Ticket): string | null {
  const open = (item.sla ?? []).filter((clock) => (clock.metAt ?? null) === null);
  return open.length === 0 ? null : (open.map((clock) => clock.dueAt).sort()[0] ?? null);
}

/** Stable, nulls last in both directions, like the API's keyset. */
function sortLikeTheKeyset(items: readonly Ticket[], sort: string, direction: 1 | -1): Ticket[] {
  return items
    .map((item, index) => ({ item, index, value: sortValue(item, sort) }))
    .sort((a, b) => {
      if (a.value === b.value) return a.index - b.index;
      if (a.value === null) return 1;
      if (b.value === null) return -1;
      return (a.value < b.value ? -1 : 1) * direction;
    })
    .map(({ item }) => item);
}

function sortValue(item: Ticket, sort: string): SortValue {
  switch (sort) {
    case "priority":
      return item.priority == null ? null : (PRIORITY_RANK[item.priority] ?? 0);
    case "id":
      return item.id;
    case "state":
      return item.state;
    case "updatedAt":
      return item.updatedAt ?? null;
    case "dueAt":
      return item.dueAt ?? null;
    case "slaDueAt":
      return earliestOpenDue(item);
    default:
      return item.createdAt;
  }
}

/**
 * A small stand-in for the API's filters and sort (TicketQuery), enough for the UI tests.
 * Tags (LV-014): `testing` is left out unless includeTesting=true; then any of, none of.
 */
export function applyQuery(items: readonly Ticket[], params: URLSearchParams): Ticket[] {
  const status = params.get("status") ?? "open";
  const any = (key: string, value: string | null | undefined) => {
    const wanted = params.getAll(key);
    return wanted.length === 0 || (value !== null && value !== undefined && wanted.includes(value));
  };
  const q = params.get("q")?.toLowerCase();
  const slaStatus = (item: Ticket): string => {
    const status = summariseSla(item.sla, Date.now()).status;
    return status === "breached" || status === "at_risk" ? status : "ok";
  };
  const assignee = params.get("assigneeId");
  const list = (key: string) => params.getAll(key).flatMap((value) => value.split(","));
  const anyTag = list("tag");
  const noTag = list("excludeTag");
  const testing = params.get("includeTesting") === "true";
  const filtered = items.filter((item) => {
    const tags = item.tags ?? [];
    if (!testing && tags.includes("testing")) return false;
    if (anyTag.length > 0 && !anyTag.some((tag) => tags.includes(tag))) return false;
    if (noTag.some((tag) => tags.includes(tag))) return false;
    const closed = (item.closedAt ?? null) !== null;
    if (status === "open" && closed) return false;
    if (status === "closed" && !closed) return false;
    if (assignee !== null && item.assigneeId !== assignee) return false;
    if (q !== undefined && !`${item.id} ${item.title}`.toLowerCase().includes(q)) return false;
    return (
      any("type", item.type) &&
      any("state", item.state) &&
      any("priority", item.priority) &&
      any("classification", item.classification) &&
      any("slaStatus", slaStatus(item)) &&
      any("assignmentGroupId", item.assignmentGroupId)
    );
  });
  const sort = params.get("sort");
  if (sort === null) return filtered;
  const direction = params.get("order") === "asc" ? 1 : -1;
  return sortLikeTheKeyset(filtered, sort, direction);
}

export interface Recorded {
  method: string;
  path: string;
  search: string;
}

export interface QueueServer {
  requests: Recorded[];
  setQueues(queues: Queue[]): void;
  setTickets(queueId: string, tickets: Ticket[]): void;
}

type Listener = Parameters<typeof server.events.on<"request:start">>[1];
const listeners: Listener[] = [];

/** Removes the request recorders of `serveQueue`; call it in `afterEach`. */
export function stopRecording(): void {
  for (const listener of listeners.splice(0)) {
    server.events.removeListener("request:start", listener);
  }
}

/**
 * Serves `/queues`, `/me`, `/assignment-groups` and `/queues/:id/tickets` (with the
 * filters and sort of `applyQuery`) and records every API request.
 */
export function serveQueue({
  queues = QUEUES,
  tickets = { "soc-l2": [INCIDENT, UNASSIGNED_INCIDENT] },
  me = session(ANALYST),
  meStatus = 200,
  teams = TEAMS,
}: {
  queues?: Queue[];
  tickets?: Record<string, Ticket[]>;
  me?: Session;
  meStatus?: number;
  teams?: Team[];
} = {}): QueueServer {
  const state = { queues, tickets: { ...tickets } };
  const requests: Recorded[] = [];
  const listener: Listener = ({ request }) => {
    const url = new URL(request.url);
    requests.push({ method: request.method, path: url.pathname, search: url.search });
  };
  listeners.push(listener);
  server.events.on("request:start", listener);
  server.use(
    http.get(apiUrl("/queues"), () => HttpResponse.json(state.queues)),
    http.get(apiUrl("/me"), () =>
      HttpResponse.json(
        (meStatus === 200 ? me : { code: "unauthorized", message: "No session" }) as JsonBodyType,
        { status: meStatus },
      ),
    ),
    http.get(apiUrl("/assignment-groups"), () => HttpResponse.json(teams)),
    http.get(apiUrl("/queues/:queueId/tickets"), ({ params, request }) => {
      const list = state.tickets[String(params.queueId)];
      if (list === undefined) {
        return HttpResponse.json(
          { code: "not_found", message: "Queue not found" },
          { status: 404 },
        );
      }
      const items = applyQuery(list, new URL(request.url).searchParams);
      return HttpResponse.json({ items, nextCursor: null, total: items.length });
    }),
  );
  return {
    requests,
    setQueues: (next) => {
      state.queues = next;
    },
    setTickets: (queueId, next) => {
      state.tickets[queueId] = next;
    },
  };
}

/** Answers POST `path` and returns the request bodies it received. */
export function serveMutation(path: string, response: JsonBodyType, status = 200): unknown[] {
  const bodies: unknown[] = [];
  server.use(
    http.post(apiUrl(path), async ({ request }) => {
      bodies.push(await request.json());
      return HttpResponse.json(response, { status });
    }),
  );
  return bodies;
}

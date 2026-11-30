import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type HttpHandler, type JsonBodyType } from "msw";

type Json = Record<string, unknown>;

const API = "/api/v1";
const AT = "2026-10-27T07:42:00Z";

function team(id: string, label: string, description: string, color: string, active = true) {
  return {
    id,
    label,
    description,
    kind: "team",
    color,
    active,
    createdBy: "kzimmermann",
    createdAt: AT,
    updatedBy: "kzimmermann",
    updatedAt: AT,
  };
}

const catalog: Json[] = [
  {
    id: "testing",
    label: "Test item",
    description: "Canaries, scenario runs and operator rehearsals. Set by KNOTS only.",
    kind: "system",
    color: "warning",
    active: true,
  },
  {
    id: "migrated-history",
    label: "Migrated history",
    description: "Imported from the previous ticket system. Set by KNOTS only.",
    kind: "system",
    color: "neutral",
    active: true,
  },
  team(
    "phishing-campaign-2026-10",
    "Phishing campaign 2026-10",
    "Invoice and payroll phishing waves of October 2026 and their follow-ups.",
    "accent",
  ),
  team(
    "phishing-campaign-2026-08",
    "Phishing campaign 2026-08",
    "Parcel notification phishing of August 2026. Closed campaign.",
    "neutral",
    false,
  ),
  team(
    "third-party",
    "Third party",
    "A supplier, service provider or vendor is involved (DORA ICT third-party risk).",
    "warning",
  ),
  team(
    "regulator-visible",
    "Regulator visible",
    "Reported to or likely to be seen by FINMA, BACS or a DORA authority.",
    "danger",
  ),
  team(
    "lessons-learned",
    "Lessons learned",
    "Review in the next lessons-learned session.",
    "success",
  ),
  team("ddos", "DDoS", "Denial of service against bank services.", "warning"),
  team("insider", "Insider", "An employee or contractor is the suspected actor.", "danger"),
  team(
    "false-positive",
    "False positive",
    "Confirmed false positive; tune the detection.",
    "neutral",
  ),
];

const base = operations["getTicket"]?.response as Json;

function item(fields: Json): Json {
  return { ...base, cidFields: [], parentId: null, ...fields };
}

const tickets: Json[] = [
  item({ tags: ["phishing-campaign-2026-10"] }),
  item({
    id: "SEC-INC-48226",
    title: "Supplier VPN account used from a new country",
    descriptionMd: "",
    descriptionHtml: "",
    state: "in_progress",
    priority: "medium",
    assigneeId: null,
    createdAt: "2026-10-28T09:12:00Z",
    updatedAt: "2026-10-28T10:00:00Z",
    sla: [],
    tags: ["third-party"],
  }),
  item({
    id: "SEC-INC-48243",
    title: "DDoS against the e-banking login",
    descriptionMd: "",
    descriptionHtml: "",
    state: "eradication",
    priority: "critical",
    createdAt: "2026-10-29T06:30:00Z",
    updatedAt: "2026-10-29T08:00:00Z",
    sla: [],
    tags: ["ddos", "regulator-visible"],
  }),
  item({
    id: "SEC-INC-48301",
    title: "KNOTS canary: Defender XDR alert on canary-ws-01",
    descriptionMd: "Synthetic canary event in the reserved namespace `canary-xdr.example`.",
    descriptionHtml:
      "<p>Synthetic canary event in the reserved namespace <code>canary-xdr.example</code>.</p>",
    state: "in_progress",
    priority: "high",
    classification: "internal",
    assignmentGroupId: "knots-canary",
    assigneeId: null,
    createdAt: "2026-10-30T08:15:00Z",
    updatedAt: "2026-10-30T08:16:00Z",
    sla: [],
    tags: ["testing"],
  }),
];

function find(id: unknown): Json | undefined {
  return tickets.find((ticket) => ticket.id === id);
}

function tagsOf(ticket: Json): string[] {
  return Array.isArray(ticket.tags) ? ticket.tags.map(String) : [];
}

function listOf(query: URLSearchParams): Json[] {
  const any = query.getAll("tag").flatMap((value) => value.split(","));
  const none = query.getAll("excludeTag").flatMap((value) => value.split(","));
  const testing = query.get("includeTesting") === "true";
  const status = query.get("status") ?? "open";
  return tickets.filter((ticket) => {
    const tags = tagsOf(ticket);
    if (!testing && tags.includes("testing")) return false;
    if (any.length > 0 && !any.some((tag) => tags.includes(tag))) return false;
    if (none.some((tag) => tags.includes(tag))) return false;
    const closed = ticket.closedAt != null;
    return status === "all" || (status === "closed" ? closed : !closed);
  });
}

function error(status: number, code: string, reason?: string) {
  return HttpResponse.json(
    { code, message: "x", ...(reason === undefined ? {} : { details: { reason } }) },
    { status },
  );
}

function change(ticketId: unknown, tagId: string, adding: boolean) {
  const ticket = find(ticketId);
  if (ticket === undefined) return undefined;
  const tag = catalog.find((entry) => entry.id === tagId);
  if (tag?.kind === "system") return error(403, "forbidden", "system_tag");
  if (tag === undefined) return error(422, "validation_failed", "tag_unknown");
  if (adding && tag.active !== true) return error(422, "validation_failed", "tag_inactive");
  const current = tagsOf(ticket).filter((id) => id !== tagId);
  ticket.tags = (adding ? [...current, tagId] : current).sort();
  ticket.updatedAt = new Date().toISOString();
  return HttpResponse.json(ticket as JsonBodyType);
}

/**
 * Dev only (`vite dev` with MSW): the tag catalog of the demo seed and a few tagged work
 * items, including a canary item tagged `testing` that the queue shows only with "Show
 * test items". Adding and removing team tags works; system tags answer 403 `system_tag`
 * like the API. Loaded by `src/shell/devMocks.ts`; never in production. Fictional data.
 */
export const handlers: readonly HttpHandler[] = [
  http.get(`${API}/tags`, ({ request }) => {
    const all = new URL(request.url).searchParams.get("includeInactive") === "true";
    return HttpResponse.json(catalog.filter((tag) => all || tag.active === true) as JsonBodyType);
  }),
  http.post(`${API}/tags`, async ({ request }) => {
    const body = (await request.json()) as Json;
    if (catalog.some((tag) => tag.id === body.id)) return error(409, "conflict");
    const tag = team(
      String(body.id),
      String(body.label),
      String(body.description ?? ""),
      String(body.color ?? "neutral"),
    );
    catalog.push(tag);
    return HttpResponse.json(tag as JsonBodyType, { status: 201 });
  }),
  http.patch(`${API}/tags/:tagId`, async ({ params, request }) => {
    const tag = catalog.find((entry) => entry.id === params.tagId);
    if (tag === undefined) return error(404, "not_found");
    if (tag.kind === "system") return error(403, "forbidden", "system_tag");
    const body = (await request.json()) as Json;
    for (const key of ["label", "description", "color", "active"]) {
      if (body[key] !== undefined && body[key] !== null) tag[key] = body[key];
    }
    tag.updatedAt = new Date().toISOString();
    return HttpResponse.json(tag as JsonBodyType);
  }),
  http.post(`${API}/tickets/:ticketId/tags`, async ({ params, request }) => {
    const body = (await request.json()) as Json;
    return change(params.ticketId, String(body.tagId), true);
  }),
  http.delete(`${API}/tickets/:ticketId/tags/:tagId`, ({ params }) =>
    change(params.ticketId, String(params.tagId), false),
  ),
  http.get(`${API}/tickets/:ticketId`, ({ params }) => {
    const ticket = find(params.ticketId);
    const fallThroughToTheContractFixture = undefined;
    return ticket === undefined
      ? fallThroughToTheContractFixture
      : HttpResponse.json(ticket as JsonBodyType);
  }),
  http.get(`${API}/queues/:queueId/tickets`, ({ request }) =>
    HttpResponse.json({
      items: listOf(new URL(request.url).searchParams),
      nextCursor: null,
    } as JsonBodyType),
  ),
];

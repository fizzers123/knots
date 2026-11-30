import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type HttpHandler, type JsonBodyType } from "msw";

const API = "/api/v1";

export const DEV_RULE_88 = "firewall_rule:fw-zh-01-88";
export const DEV_REQUEST_ID = "FW-REQ-31402";

const rule88 = {
  id: DEV_RULE_88,
  kind: "firewall_rule",
  displayName: "Rule #88 Office-Clients to Srv-Finance SMB",
  attributes: {
    firewall: "fw-zh-01",
    policyId: 88,
    sourceZoneId: "zone:office-clients",
    destinationZoneId: "zone:srv-finance",
    services: ["SMB"],
    action: "accept",
    hits90d: 18233,
    comments: "Temporary: all clients until FSSO is live",
  },
  sources: ["fortigate"],
};

function fixtureTicket(): Record<string, unknown> {
  const response = operations.getTicket?.response;
  return typeof response === "object" && response !== null
    ? (response as Record<string, unknown>)
    : {};
}

const request = {
  ...fixtureTicket(),
  id: DEV_REQUEST_ID,
  type: "firewall_request",
  title: "Finance clients to Srv-Finance SMB",
  descriptionMd:
    "Finance staff need SMB access to `FS-ZH01` for the month-end close.\n\n" +
    "Scope: Finance clients only. Opened to Office-Clients until FSSO is live.",
  state: "implemented",
  priority: "medium",
  classification: "internal",
  cidFields: [],
  assignmentGroupId: "network-security",
  assigneeId: "msteiner",
  requesterId: "rhuber",
  createdBy: "rhuber",
  parentId: null,
  createdAt: "2022-03-14T09:00:00Z",
  updatedAt: "2022-03-16T10:00:00Z",
  dueAt: null,
  slaPolicyId: null,
  sla: [],
  tags: [],
};

function json(body: unknown) {
  return HttpResponse.json(body as JsonBodyType);
}

/**
 * Dev only (`vite dev` with MSW): the walk of the demo script, incident -> rule #88 ->
 * FW-REQ-31402 in the side peek (RD-011). The contract fixtures answer every entity id with
 * LAPTOP-ZH-0412 and every work item id with SEC-INC-48213, so without these the drawer
 * and the peek would show the wrong things. Loaded by `src/shell/devMocks.ts`; never in
 * production. Fictional data: documentation ranges and the demo people only.
 */
export const handlers: readonly HttpHandler[] = [
  http.get(`${API}/entities/:entityId`, ({ params }) =>
    params.entityId === DEV_RULE_88 ? json(rule88) : undefined,
  ),
  http.get(`${API}/tickets/:ticketId`, ({ params }) =>
    params.ticketId === DEV_REQUEST_ID ? json(request) : undefined,
  ),
  http.get(`${API}/tickets/:ticketId/context`, ({ params }) =>
    params.ticketId === DEV_REQUEST_ID ? json([]) : undefined,
  ),
  http.get(`${API}/tickets/:ticketId/children`, ({ params }) =>
    params.ticketId === DEV_REQUEST_ID ? json([]) : undefined,
  ),
];

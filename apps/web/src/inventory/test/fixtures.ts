import { operations, schemas } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type JsonBodyType } from "msw";

import { apiUrl, server } from "../../shell/test/server";
import type { HostContext, ServiceDetail, TicketServices } from "../queries";

/**
 * Inventory test data in the shape of the KN-012 API and its demo seed (Example
 * Privatbank AG, fictional). Built from the contract's fixtures and validated with the
 * generated zod schemas, then served through MSW overrides.
 */
export const INCIDENT_ID = "SEC-INC-48213";
/** The problem about rule #88 (seed: "Rule #88 still open to all office clients"). */
export const RULE_88_TICKET_ID = "SEC-PRB-48241";
export const SYNCED = "2026-10-27T07:42:00Z";

export const clientWorkplace = {
  id: "AA-1042",
  entityId: "service:aa-1042",
  name: "Client Workplace",
  description: "Managed Windows clients of the Zurich head office.",
  criticality: "tier2",
  dataClassification: "confidential",
  ownerId: "nammann",
  businessUnit: "IT Workplace Services",
} as const;

export const financeFileServices = {
  id: "AA-1107",
  entityId: "service:aa-1107",
  name: "Finance File Services",
  criticality: "tier1",
  dataClassification: "confidential",
  ownerId: "rhuber",
  businessUnit: "Finance",
} as const;

export const laptop: HostContext = schemas.GetHostContextResponse.parse({
  hostEntityId: "device:laptop-zh-0412",
  hostName: "LAPTOP-ZH-0412",
  status: "ok",
  source: "servicenow-cmdb",
  fetchedAt: SYNCED,
  serviceInstance: {
    id: "AT-1043",
    entityId: "service_instance:at-1043",
    serviceId: "AA-1042",
    environment: "PROD",
    name: "Client Workplace PROD",
  },
  service: clientWorkplace,
  owner: { id: "nammann", displayName: "Nadia Ammann" },
});

export const fileServer: HostContext = schemas.GetHostContextResponse.parse({
  hostEntityId: "device:fs-zh01",
  hostName: "FS-ZH01",
  status: "ok",
  source: "servicenow-cmdb",
  fetchedAt: SYNCED,
  serviceInstance: {
    id: "AT-1108",
    entityId: "service_instance:at-1108",
    serviceId: "AA-1107",
    environment: "PROD",
    name: "Finance File Services PROD",
  },
  service: financeFileServices,
  owner: { id: "rhuber", displayName: "R. Huber" },
});

export function ticketServices(
  ticketId: string,
  hosts: readonly HostContext[],
  status: TicketServices["status"] = "ok",
): TicketServices {
  const services = hosts.flatMap((host) => (host.service == null ? [] : [host.service]));
  return schemas.GetTicketServicesResponse.parse({ ticketId, status, hosts, services });
}

/** `hosts` as the API answers when the last sync is `ageMs` old (degraded, NFR-12). */
export function staleHosts(hosts: readonly HostContext[], ageMs: number): HostContext[] {
  const fetchedAt = new Date(Date.now() - ageMs).toISOString();
  return hosts.map((host) => ({
    ...host,
    status: "degraded",
    fetchedAt,
    message: `CMDB not synced since ${fetchedAt.slice(0, 16)}; showing the last synced data.`,
  }));
}

export const financeDetail: ServiceDetail = schemas.GetServiceResponse.parse({
  service: financeFileServices,
  owner: { id: "rhuber", displayName: "R. Huber" },
  instances: [
    {
      id: "AT-1107",
      entityId: "service_instance:at-1107",
      serviceId: "AA-1107",
      environment: "TEST",
      name: "Finance File Services TEST",
    },
    {
      id: "AT-1108",
      entityId: "service_instance:at-1108",
      serviceId: "AA-1107",
      environment: "PROD",
      name: "Finance File Services PROD",
    },
  ],
});

export function serveTicketServices(body: TicketServices | JsonBodyType, status = 200) {
  const ticketId =
    typeof body === "object" && body !== null && "ticketId" in body
      ? String(body.ticketId)
      : ":ticketId";
  server.use(
    http.get(apiUrl(`/tickets/${ticketId}/services`), () =>
      HttpResponse.json(body as JsonBodyType, { status }),
    ),
  );
}

/** A second work item: the contract fixture's incident, turned into the rule #88 problem. */
export function serveRule88Ticket() {
  const incident = operations["getTicket"]?.response as Record<string, unknown>;
  const ticket = schemas.GetTicketResponse.parse({
    ...incident,
    id: RULE_88_TICKET_ID,
    type: "problem",
    title: "Rule #88 still open to all office clients: FSSO never went live",
    descriptionMd: "FW-REQ-31402 approved SMB to FS-ZH01 for Finance staff only.",
    state: "in_progress",
    priority: "medium",
    assignmentGroupId: "network-security",
    slaPolicyId: null,
    sla: [],
  });
  server.use(
    http.get(apiUrl(`/tickets/${RULE_88_TICKET_ID}`), () => HttpResponse.json(ticket)),
    http.get(apiUrl(`/tickets/${RULE_88_TICKET_ID}/context`), () => HttpResponse.json([])),
    http.get(apiUrl(`/tickets/${RULE_88_TICKET_ID}/children`), () => HttpResponse.json([])),
  );
  return ticket;
}

const SOURCES = ["servicenow-cmdb"];

/** The inventory part of the entity graph, as the CMDB sync writes it (KN-012). */
export const inventoryEntities = schemas.GetEntityNeighbourhoodResponse.parse({
  root: "service:aa-1107",
  depth: 1,
  entities: [
    {
      id: "service:aa-1107",
      kind: "service",
      displayName: "Finance File Services",
      attributes: {
        classification: "internal",
        serviceId: "AA-1107",
        criticality: "tier1",
        dataClassification: "confidential",
        businessUnit: "Finance",
        ownerId: "rhuber",
      },
      sources: SOURCES,
    },
    {
      id: "service_instance:at-1108",
      kind: "service_instance",
      displayName: "Finance File Services PROD",
      attributes: {
        classification: "internal",
        serviceInstanceId: "AT-1108",
        serviceId: "AA-1107",
        environment: "PROD",
      },
      sources: SOURCES,
    },
    {
      id: "device:fs-zh01",
      kind: "device",
      displayName: "FS-ZH01",
      attributes: { classification: "internal", serviceInstanceId: "AT-1108" },
      sources: SOURCES,
    },
    {
      id: "user:rhuber",
      kind: "user",
      displayName: "R. Huber",
      attributes: {},
      sources: SOURCES,
    },
  ],
  edges: [],
}).entities;

const inventoryEdges = [
  { from: "device:fs-zh01", to: "service_instance:at-1108", kind: "runs_on" },
  { from: "service_instance:at-1108", to: "service:aa-1107", kind: "instance_of" },
  { from: "service:aa-1107", to: "user:rhuber", kind: "owned_by" },
] as const;

const notFound = () =>
  HttpResponse.json({ code: "not_found", message: "Not found" }, { status: 404 });

/** Serves the inventory entities, their depth-1 neighbourhood and Finance File Services. */
export function serveInventoryGraph() {
  const byId = new Map(inventoryEntities.map((entity) => [entity.id, entity]));
  const edges = inventoryEdges;
  const idOf = (params: Record<string, string | readonly string[] | undefined>) =>
    decodeURIComponent(String(params["entityId"]));
  server.use(
    http.get(apiUrl("/entities/:entityId"), ({ params }) => {
      const entity = byId.get(idOf(params));
      return entity === undefined ? notFound() : HttpResponse.json(entity);
    }),
    http.get(apiUrl("/entities/:entityId/neighbourhood"), ({ params }) => {
      const root = idOf(params);
      const near = edges.filter((edge) => edge.from === root || edge.to === root);
      const ids = new Set([root, ...near.flatMap((edge) => [edge.from, edge.to])]);
      return HttpResponse.json({
        root,
        depth: 1,
        entities: inventoryEntities.filter((entity) => ids.has(entity.id)),
        edges: near,
      } as JsonBodyType);
    }),
    http.get(apiUrl("/entities/:entityId/provenance"), () => notFound()),
    http.get(apiUrl("/inventory/services/AA-1107"), () => HttpResponse.json(financeDetail)),
  );
}

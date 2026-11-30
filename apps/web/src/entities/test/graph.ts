import { http, HttpResponse } from "msw";

import { apiUrl, server } from "../../shell/test/server";
import type { Entity, Neighbourhood, Provenance } from "../queries";

export const RULE_88 = "firewall_rule:fw-zh-01-88";
export const RULE_88_NAME = "Rule #88 Office-Clients to Srv-Finance SMB";
export const LAPTOP = "device:laptop-zh-0412";
export const OFFICE_CLIENTS = "zone:office-clients";
export const SRV_FINANCE = "zone:srv-finance";
export const STEINER = "user:msteiner";
export const HUBER = "user:rhuber";
export const STEINER_COMMENT = "Finance staff only, until FSSO is live.";

/**
 * A small demo graph for the drawer tests: LAPTOP-ZH-0412 in zone Office-Clients, rule
 * #88 from Office-Clients to Srv-Finance, created by FW-REQ-31402 and approved by
 * M. Steiner. The contract's MSW fixtures answer every id with the same entity, so the
 * tests serve this graph instead. All names and ids are fictional.
 */
export const ENTITIES: Record<string, Entity> = {
  [LAPTOP]: {
    id: LAPTOP,
    kind: "device",
    displayName: "LAPTOP-ZH-0412",
    attributes: { os: "Windows 11", isolated: true, zone: "office-clients" },
    sources: ["defender-endpoint", "fortinac"],
  },
  [OFFICE_CLIENTS]: {
    id: OFFICE_CLIENTS,
    kind: "zone",
    displayName: "Office-Clients",
    attributes: { cidr: "198.51.100.0/24" },
    sources: ["fortigate"],
  },
  [SRV_FINANCE]: {
    id: SRV_FINANCE,
    kind: "zone",
    displayName: "Srv-Finance",
    attributes: {},
    sources: ["fortigate"],
  },
  [RULE_88]: {
    id: RULE_88,
    kind: "firewall_rule",
    displayName: RULE_88_NAME,
    attributes: { hits90d: 18233, service: "SMB" },
    sources: ["fortigate"],
  },
  [STEINER]: {
    id: STEINER,
    kind: "user",
    displayName: "M. Steiner",
    attributes: { department: "Network Security" },
    sources: ["active-directory"],
  },
  [HUBER]: {
    id: HUBER,
    kind: "user",
    displayName: "R. Huber",
    attributes: { department: "Finance" },
    sources: ["active-directory"],
  },
};

const EDGES: Neighbourhood["edges"] = [
  { from: LAPTOP, to: OFFICE_CLIENTS, kind: "located_in", sources: ["fortinac"] },
  { from: RULE_88, to: OFFICE_CLIENTS, kind: "allowed_by", sources: ["fortigate"] },
  { from: RULE_88, to: SRV_FINANCE, kind: "grants_access_to", sources: ["fortigate"] },
  { from: HUBER, to: RULE_88, kind: "owns", sources: [] },
];

export function neighbourhoodOf(root: string): Neighbourhood {
  const edges = EDGES.filter((edge) => edge.from === root || edge.to === root);
  const ids = new Set(edges.flatMap((edge) => [edge.from, edge.to]));
  const entities = [...ids].flatMap((id) => (ENTITIES[id] === undefined ? [] : [ENTITIES[id]]));
  return { root, depth: 1, entities, edges };
}

export const RULE_88_PROVENANCE: Provenance = {
  objectId: RULE_88,
  requestTicketId: "FW-REQ-31402",
  businessOwnerId: "rhuber",
  technicalOwnerGroupId: "network-security",
  reason: "Finance staff need SMB to Srv-Finance. Opened to all clients until FSSO.",
  approvals: [
    {
      id: "6f1c2b0e-1d2a-4c3b-9e8f-0a1b2c3d4e5f",
      subjectType: "ticket",
      subjectId: "FW-REQ-31402",
      step: 1,
      requestedBy: "rhuber",
      approverGroupId: "network-security",
      approverId: "msteiner",
      decision: "approve",
      note: STEINER_COMMENT,
      decidedAt: "2022-03-15T09:00:00Z",
    },
  ],
  nextReviewAt: "2026-12-31T00:00:00Z",
};

const notFound = () =>
  HttpResponse.json({ code: "not_found", message: "Not found" }, { status: 404 });

function idOf(params: Record<string, string | readonly string[] | undefined>): string {
  return decodeURIComponent(String(params.entityId));
}

/** Serves the demo graph; `provenance` overrides the answer per entity id. */
export function serveGraph(provenance: Record<string, Provenance | null> = {}): void {
  server.use(
    http.get(apiUrl("/entities/:entityId"), ({ params }) => {
      const entity = ENTITIES[idOf(params)];
      return entity === undefined ? notFound() : HttpResponse.json(entity);
    }),
    http.get(apiUrl("/entities/:entityId/neighbourhood"), ({ params }) =>
      HttpResponse.json(neighbourhoodOf(idOf(params))),
    ),
    http.get(apiUrl("/entities/:entityId/provenance"), ({ params }) => {
      const id = idOf(params);
      const answer = id in provenance ? provenance[id] : id === RULE_88 ? RULE_88_PROVENANCE : null;
      return answer === null || answer === undefined ? notFound() : HttpResponse.json(answer);
    }),
    http.get(apiUrl("/assignment-groups"), () =>
      HttpResponse.json([
        {
          id: "network-security",
          name: "Network Security",
          capability: "firewall_policy",
          topic: "network_firewall",
          members: ["msteiner"],
        },
      ]),
    ),
    http.get(apiUrl("/connectors"), () =>
      HttpResponse.json([
        {
          id: "fortigate",
          product: "FortiGate",
          capabilities: ["firewall_policy"],
          state: "ok",
          checkedAt: "2026-10-27T07:42:00Z",
          message: null,
        },
        {
          id: "defender-endpoint",
          product: "Microsoft Defender for Endpoint",
          capabilities: ["detection", "orchestration"],
          state: "ok",
          checkedAt: "2026-10-27T07:42:00Z",
          message: null,
        },
      ]),
    ),
  );
}

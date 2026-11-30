import { http, HttpResponse, type HttpHandler } from "msw";

import type { SearchHit } from "../shell/queries";

/**
 * Dev only (`vite dev` with MSW): `GET /search` answers from a few demo hits, filtered by
 * `q` like the API (the id or the title contains it, case-insensitive), so the palette
 * shows rule #88, its request and the change in the demo walk. The contract fixture answers
 * every query with LAPTOP-ZH-0412 only. Loaded by `src/shell/devMocks.ts`; never in
 * production. Fictional data: the demo scenario's ids and people only.
 */
export const DEV_SEARCH_HITS: readonly SearchHit[] = [
  {
    kind: "entity",
    id: "firewall_rule:fw-zh-01-88",
    title: "Rule #88 Office-Clients to Srv-Finance, SMB",
    subtitle: "FortiGate fw-zh-01, created by FW-REQ-31402",
  },
  {
    kind: "ticket",
    id: "FW-REQ-31402",
    title: "Finance clients to Srv-Finance SMB",
    subtitle: "Firewall request, Network Security",
  },
  {
    kind: "ticket",
    id: "FW-CHG-48231",
    title: "Narrow rule #88 to Finance",
    subtitle: "Firewall change, linked to SEC-INC-48213",
  },
  { kind: "ticket", id: "SEC-INC-48213", title: "Malware contained on LAPTOP-ZH-0412" },
  { kind: "entity", id: "zone:srv-finance", title: "Srv-Finance", subtitle: "Zone, FS-ZH01" },
  { kind: "entity", id: "device:laptop-zh-0412", title: "LAPTOP-ZH-0412" },
  { kind: "entity", id: "user:jmeier", title: "Jana Meier", subtitle: "Finance" },
  { kind: "entity", id: "ip:203.0.113.47", title: "203.0.113.47" },
];

/** The demo hits whose id or title contains `q`. */
export function devSearch(q: string): SearchHit[] {
  const needle = q.trim().toLowerCase();
  return DEV_SEARCH_HITS.filter((hit) =>
    [hit.id, hit.title].some((value) => value.toLowerCase().includes(needle)),
  );
}

export const handlers: readonly HttpHandler[] = [
  http.get("/api/v1/search", ({ request }) =>
    HttpResponse.json(devSearch(new URL(request.url).searchParams.get("q") ?? "")),
  ),
];

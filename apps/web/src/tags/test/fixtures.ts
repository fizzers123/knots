import { schemas } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type JsonBodyType } from "msw";

import { apiUrl, server } from "../../shell/test/server";
import type { Tag } from "../model";

/**
 * Tag catalog and request capture for the tag tests. Fictional: the demo seed's catalog.
 */
export const CATALOG: Tag[] = schemas.ListTagsResponse.parse([
  {
    id: "testing",
    label: "Test item",
    description: "Canaries, scenario runs and operator rehearsals. Set by KNOTS only.",
    kind: "system",
    color: "warning",
  },
  {
    id: "migrated-history",
    label: "Migrated history",
    description: "Imported from the previous ticket system. Set by KNOTS only.",
    kind: "system",
  },
  {
    id: "phishing-campaign-2026-10",
    label: "Phishing campaign 2026-10",
    description: "Invoice and payroll phishing waves of October 2026.",
    kind: "team",
    color: "accent",
    createdBy: "kzimmermann",
    createdAt: "2026-10-01T07:00:00Z",
  },
  {
    id: "phishing-campaign-2026-08",
    label: "Phishing campaign 2026-08",
    description: "Parcel notification phishing of August 2026. Closed campaign.",
    kind: "team",
    active: false,
    createdBy: "kzimmermann",
    createdAt: "2026-08-01T07:00:00Z",
  },
  {
    id: "third-party",
    label: "Third party",
    description: "A supplier, service provider or vendor is involved.",
    kind: "team",
    color: "warning",
    createdBy: "pfrei",
    createdAt: "2026-10-01T07:00:00Z",
    updatedBy: "pfrei",
    updatedAt: "2026-10-27T08:05:00Z",
  },
  {
    id: "regulator-visible",
    label: "Regulator visible",
    description: "Reported to or likely to be seen by FINMA, BACS or a DORA authority.",
    kind: "team",
    color: "danger",
    createdBy: "pfrei",
    createdAt: "2026-10-01T07:00:00Z",
  },
]);

/** Answers `GET /tags` with the catalog and counts the requests. */
export function serveCatalog(catalog: readonly Tag[] = CATALOG): { count: () => number } {
  let count = 0;
  server.use(
    http.get(apiUrl("/tags"), () => {
      count += 1;
      return HttpResponse.json(catalog as JsonBodyType);
    }),
  );
  return { count: () => count };
}

export interface Captured {
  bodies: unknown[];
  urls: string[];
}

/** Answers `method path` with `body` and records every request. */
export function captureRequest(
  method: "post" | "patch" | "delete",
  path: string,
  status: number,
  body: (request: { url: string; json: unknown }) => JsonBodyType,
): Captured {
  const captured: Captured = { bodies: [], urls: [] };
  server.use(
    http[method](apiUrl(path), async ({ request }) => {
      const text = await request.text();
      const json: unknown = text === "" ? undefined : JSON.parse(text);
      captured.bodies.push(json);
      captured.urls.push(request.url);
      return HttpResponse.json(body({ url: request.url, json }), { status });
    }),
  );
  return captured;
}

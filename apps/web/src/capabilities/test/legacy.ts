import { http, HttpResponse } from "msw";

import { apiUrl, server } from "../../shell/test/server";

/**
 * NB-017's legacy mapping for jsdom tests, by its pure rules (`vibesoar_api.capabilities.
 * legacy`): a normalise or decision flow to its Silver or Decide notebook, a connector to
 * its Bronze intake notebook, a connector's action to its Act notebook. Before the
 * cut-over these notebooks have no versions of their own (`getNotebook` 404), so the
 * notebook page shows the flow or connector it continues.
 */
const FLOW_NOTEBOOKS: Readonly<Record<string, string>> = {
  "simple-detection": "detection/decide-detection-rules",
  "cmdb-service-context": "ticketing/enrich-service-context",
};

/** Flows without a notebook (ingest, correlate, route): 404, as the API answers. */
const UNMAPPED_FLOWS = new Set(["route-by-capability", "correlate-alerts"]);
const CODE_CONNECTORS = new Set(["cyberark", "entra-pim", "portal"]);

export function serveLegacyMapping(): void {
  server.use(
    http.get(apiUrl("/notebooks/legacy"), ({ request }) => {
      const url = new URL(request.url);
      const flowId = url.searchParams.get("flowId");
      const connectorId = url.searchParams.get("connectorId");
      const actionId = url.searchParams.get("actionId");
      const version = url.searchParams.get("version");
      const extra = version === null ? {} : { version: Number(version) };
      if (flowId !== null && !UNMAPPED_FLOWS.has(flowId)) {
        const notebookId = FLOW_NOTEBOOKS[flowId] ?? `detection/silver-${flowId}`;
        const kind = notebookId.split("/")[1]?.split("-")[0] ?? "silver";
        return HttpResponse.json({
          notebookId,
          capability: notebookId.split("/")[0],
          kind,
          ...extra,
        });
      }
      if (connectorId !== null && !CODE_CONNECTORS.has(connectorId)) {
        if (actionId !== null) {
          return HttpResponse.json({
            notebookId: `detection/act-${connectorId}-${actionId.replace(/[._]/g, "-")}`,
            capability: "detection",
            kind: "act",
            ...extra,
          });
        }
        return HttpResponse.json({
          notebookId: `detection/bronze-${connectorId}`,
          capability: "detection",
          kind: "bronze_intake",
          ...extra,
        });
      }
      return HttpResponse.json({ code: "not_found", message: "x" }, { status: 404 });
    }),
    http.get(apiUrl("/capabilities/:capability/notebooks/:stem"), () =>
      HttpResponse.json({ code: "not_found", message: "x" }, { status: 404 }),
    ),
  );
}

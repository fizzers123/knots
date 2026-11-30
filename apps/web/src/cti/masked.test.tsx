import { screen, waitFor } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiError, serveMe, serveTicket } from "../findings/test/helpers";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { ctiAttribute, indicator, C2 } from "./test/fixtures";

/**
 * AN-083: the sighting panel never reads ids out of a masked title or description: a text
 * the ticket's `maskedFields` names is no source of candidates. An unmasked text is read
 * as before, whatever it says.
 */
const C2_IP = "ip:203.0.113.47";
const IN_TITLE = "ip:203.0.113.98";
const IN_DESCRIPTION = "ip:203.0.113.99";

async function requestedEntities(maskedFields: string[]): Promise<string[]> {
  const requested: string[] = [];
  serveMe(["analyst_l2"]);
  /** `maskedFields` and the description ride along: the helper serves every field given. */
  const incident = {
    id: "SEC-INC-48213",
    type: "incident",
    title: `Beacon to \`${IN_TITLE}\``,
    descriptionMd: `Also \`${IN_DESCRIPTION}\``,
    state: "contained",
    priority: "high",
    classification: maskedFields.length > 0 ? "cid" : "confidential",
    maskedFields,
  };
  serveTicket(incident);
  server.use(
    http.get(apiUrl("/tickets/SEC-INC-48213/context"), () =>
      HttpResponse.json([
        {
          kind: "network",
          status: "ok",
          source: "fortigate",
          data: { indicatorTraffic: [{ dstIp: "203.0.113.47", bytes: 4096 }] },
        },
      ]),
    ),
    http.get(apiUrl("/tickets/SEC-INC-48213/activity"), () =>
      HttpResponse.json({ items: [], nextCursor: null }),
    ),
    http.get(apiUrl("/tickets/SEC-INC-48213/action-runs"), () => HttpResponse.json([])),
    http.get(apiUrl("/entities/:entityId"), ({ params }) => {
      requested.push(String(params.entityId));
      if (params.entityId !== C2_IP) {
        return HttpResponse.json(apiError("not_found", "x"), { status: 404 });
      }
      return HttpResponse.json({
        id: C2_IP,
        kind: "ip",
        displayName: "203.0.113.47",
        attributes: { "cti.cti-mock": ctiAttribute(indicator(C2)) },
        sources: ["taxii-cti"],
      });
    }),
  );
  await renderApp("/tickets/SEC-INC-48213");
  await screen.findByRole("region", { name: "CTI sightings" });
  await waitFor(() => expect(requested).toContain(C2_IP));
  return requested;
}

describe("sighting candidates of a masked ticket (AN-083)", { timeout: 20_000 }, () => {
  it("reads no id out of a masked title or description", async () => {
    const requested = await requestedEntities(["title", "descriptionMd"]);
    expect(requested).not.toContain(IN_TITLE);
    expect(requested).not.toContain(IN_DESCRIPTION);
  });

  it("reads the ids of an unmasked title and description", async () => {
    const requested = await requestedEntities([]);
    await waitFor(() =>
      expect(requested).toEqual(expect.arrayContaining([IN_TITLE, IN_DESCRIPTION])),
    );
  });
});

import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";

/**
 * AN-083: the linked work items of a user's risk page show the placeholder where an item's
 * `maskedFields` names its title, and a real title that reads like the marker as text.
 */
function linked(id: string, maskedFields: string[]): Record<string, unknown> {
  return {
    id,
    type: "incident",
    title: "[CID masked]",
    state: "in_progress",
    priority: maskedFields.includes("priority") ? null : "high",
    classification: maskedFields.length > 0 ? "cid" : "confidential",
    createdAt: "2026-10-29T18:05:00Z",
    via: ["signal"],
    maskedFields,
  };
}

describe("masked fields of linked work items (AN-083)", () => {
  it("shows the placeholder for a masked title, a lookalike as text", async () => {
    serveMe(["analyst_l1"], ["soc-l1"], "avogel");
    server.use(
      http.get(apiUrl("/ueba/users/u10227/risk"), () =>
        HttpResponse.json({
          userId: "u10227",
          entityId: "user:u10227",
          displayName: "Demo Employee C (u10227)",
          scores: [],
          tickets: [linked("SEC-INC-48198", ["title", "priority"]), linked("SEC-INC-48199", [])],
          entities: [],
        }),
      ),
    );
    await renderApp("/ueba/users/u10227");
    const region = await screen.findByRole("region", { name: "Linked work items" });
    const item = (id: string) => within(region).getByRole("link", { name: id }).closest("li");
    const masked = item("SEC-INC-48198");
    expect(masked?.querySelector("[data-cid-masked]")).not.toBeNull();
    expect(masked?.textContent).not.toContain("[CID masked]");
    const lookalike = item("SEC-INC-48199");
    expect(lookalike?.querySelector("[data-cid-masked]")).toBeNull();
    expect(lookalike?.textContent).toContain("[CID masked]");
  });
});

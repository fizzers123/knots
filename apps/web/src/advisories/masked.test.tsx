import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { serveMe, serveTicket } from "../findings/test/helpers";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";

/**
 * AN-083: creating hunts and vulnerabilities from an advisory never copies a masked title
 * into the new work items: a field the advisory's `maskedFields` names starts empty. A real
 * title that reads like the marker is copied like any title.
 */
const ADVISORY = {
  id: "SEC-ADV-50190",
  type: "threat_advisory",
  title: "[CID masked]",
  state: "applicable",
  priority: "critical",
};

async function titles(maskedFields: string[]): Promise<string[]> {
  serveMe(["analyst_l2"]);
  const advisoryWithMaskedFields = {
    ...ADVISORY,
    classification: maskedFields.length > 0 ? "cid" : "internal",
    maskedFields,
  };
  serveTicket(advisoryWithMaskedFields);
  server.use(
    http.get(apiUrl(`/advisories/${ADVISORY.id}/applicability`), () =>
      HttpResponse.json({
        ticketId: ADVISORY.id,
        status: "applicable",
        checkedAt: "2026-10-27T09:30:00Z",
        criteria: ["CVE-2026-2171"],
        matchedServiceIds: ["AA-1520"],
        matchedHostIds: [],
        message: "One gateway runs an affected version.",
      }),
    ),
  );
  const { user } = await renderApp(`/tickets/${ADVISORY.id}`);
  const panel = await screen.findByRole("region", { name: "Applicability" });
  await within(panel).findByText("AA-1520");
  await user.click(within(panel).getByRole("button", { name: "Create hunts and vulnerabilities" }));
  return ["Work item 1", "Work item 2"].map(
    (name) =>
      (
        within(within(panel).getByRole("group", { name })).getByLabelText(
          "Title",
        ) as HTMLInputElement
      ).value,
  );
}

describe("advisory children from a masked advisory (AN-083)", { timeout: 20_000 }, () => {
  it("leaves the title empty when the advisory's title is masked", async () => {
    expect(await titles(["title"])).toEqual(["", ""]);
  });

  it("copies a real title that reads like the marker", async () => {
    const [hunt, vulnerability] = await titles([]);
    expect(hunt).toContain("[CID masked]");
    expect(vulnerability).toContain("[CID masked]");
  });
});

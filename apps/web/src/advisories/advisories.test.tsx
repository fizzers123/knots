import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import {
  apiError,
  capture,
  FORM_TYPING_TIMEOUT_MS,
  serveMe,
  serveTicket,
  workItem,
} from "../findings/test/helpers";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";

/**
 * The advisory view on the ticket page (SEC-ADV): applicability result, "Run check" and
 * creating threat hunts and vulnerabilities once applicable, with error states (MSW).
 */
const ADVISORY = {
  id: "SEC-ADV-50190",
  type: "threat_advisory",
  title: "BACS warning: VPN appliance vulnerability",
  state: "applicable",
  priority: "critical",
};
const RESULT = {
  ticketId: ADVISORY.id,
  status: "applicable",
  checkedAt: "2026-10-27T09:30:00Z",
  criteria: ["CVE-2026-2171", "vpn-appliance < 7.4.2"],
  matchedServiceIds: ["AA-1520"],
  matchedHostIds: ["device:vpn-zh-01", "device:vpn-ge-01"],
  message: "Two gateways run an affected version.",
};

async function openAdvisory(state = "applicable", roles = ["analyst_l2"]) {
  serveMe(roles);
  serveTicket({ ...ADVISORY, state });
  const rendered = await renderApp(`/tickets/${ADVISORY.id}`);
  const panel = await screen.findByRole("region", { name: "Applicability" });
  if (!roles.includes("auditor")) await within(panel).findByRole("button", { name: "Run check" });
  return { ...rendered, panel };
}

describe("advisory applicability", { timeout: FORM_TYPING_TIMEOUT_MS }, () => {
  it("shows criteria, status, matched services and hosts, and the message", async () => {
    server.use(
      http.get(apiUrl(`/advisories/${ADVISORY.id}/applicability`), () => HttpResponse.json(RESULT)),
    );
    const { panel } = await openAdvisory();
    expect(await within(panel).findByText("Applicable")).toBeTruthy();
    const criteria = within(panel).getByRole("list", { name: "Criteria" });
    expect(
      within(criteria)
        .getAllByRole("listitem")
        .map((li) => li.textContent),
    ).toEqual(RESULT.criteria);
    const services = within(panel).getByRole("list", { name: "Matched services" });
    expect(services.textContent).toBe("AA-1520");
    const hosts = within(panel).getByRole("list", { name: "Matched hosts" });
    expect(within(hosts).getAllByRole("link")).toHaveLength(2);
    expect(within(panel).getByText("Two gateways run an affected version.")).toBeTruthy();
  });

  it("says when the advisory was never checked and runs the check", async () => {
    server.use(
      http.get(apiUrl(`/advisories/${ADVISORY.id}/applicability`), () =>
        HttpResponse.json(apiError("not_found", "No check"), { status: 404 }),
      ),
    );
    const check = capture("post", `/advisories/${ADVISORY.id}/applicability`, 200, {
      ...RESULT,
      status: "unknown",
      matchedServiceIds: [],
      matchedHostIds: [],
      message: null,
    });
    const { user, panel } = await openAdvisory("assessing");
    expect(
      await within(panel).findByText(
        "This advisory has not been checked against the inventory yet.",
      ),
    ).toBeTruthy();
    await user.click(within(panel).getByRole("button", { name: "Run check" }));
    expect((await within(panel).findByRole("status")).textContent).toBe("Check finished.");
    expect(check.count()).toBe(1);
    expect(within(panel).getByText("Unknown")).toBeTruthy();
    expect(within(panel).getByText(/nothing could be concluded/)).toBeTruthy();
  });

  it.each([
    ["no_criteria", 409, "The advisory names no criteria (CVE, service, tag or product) to check."],
    ["advisory_closed", 409, "The advisory is closed and can no longer be checked."],
    [
      "connector_unavailable",
      503,
      "The inventory is unavailable right now. Try the check again later.",
    ],
  ])("explains a failed check (%s)", async (code, status, text) => {
    capture("post", `/advisories/${ADVISORY.id}/applicability`, status, apiError(code, "x"));
    const { user, panel } = await openAdvisory("assessing");
    await user.click(within(panel).getByRole("button", { name: "Run check" }));
    expect((await within(panel).findByRole("alert")).textContent).toBe(text);
  });

  it("creates threat hunts and vulnerabilities for an applicable advisory", async () => {
    server.use(
      http.get(apiUrl(`/advisories/${ADVISORY.id}/applicability`), () => HttpResponse.json(RESULT)),
    );
    const create = capture("post", `/advisories/${ADVISORY.id}/children`, 201, [
      workItem({ id: "SEC-HUN-50191", type: "threat_hunt", title: "Hunt", state: "open" }),
      workItem({ id: "SEC-VUL-50192", type: "vulnerability", title: "Patch", state: "open" }),
    ]);
    const { user, panel } = await openAdvisory();
    await within(panel).findByText("AA-1520");
    await user.click(
      within(panel).getByRole("button", { name: "Create hunts and vulnerabilities" }),
    );
    const second = within(panel).getByRole("group", { name: "Work item 2" });
    const title = within(second).getByLabelText("Title");
    await user.clear(title);
    await user.type(title, "Patch the VPN appliances (CVE-2026-2171)");
    await user.click(within(panel).getByRole("button", { name: "Create work items" }));

    const status = await within(panel).findByRole("status");
    expect(within(status).getByRole("link", { name: "SEC-HUN-50191" })).toBeTruthy();
    expect(within(status).getByRole("link", { name: "SEC-VUL-50192" })).toBeTruthy();
    expect(create.bodies).toEqual([
      {
        items: [
          {
            type: "threat_hunt",
            title: `Hunt: ${ADVISORY.title}`,
            priority: "critical",
            assignmentGroupId: "soc-l2",
            serviceIds: ["AA-1520"],
          },
          {
            type: "vulnerability",
            title: "Patch the VPN appliances (CVE-2026-2171)",
            priority: "critical",
            assignmentGroupId: "soc-l2",
            serviceIds: ["AA-1520"],
          },
        ],
      },
    ]);
  });

  it("offers children only once the advisory is applicable", async () => {
    const { panel } = await openAdvisory("assessing");
    expect(
      within(panel).getByText(
        "Threat hunts and vulnerabilities can be created once the advisory is Applicable.",
      ),
    ).toBeTruthy();
    expect(
      within(panel).queryByRole("button", { name: "Create hunts and vulnerabilities" }),
    ).toBeNull();
  });

  it("shows 409 advisory_not_applicable when creating children", async () => {
    capture(
      "post",
      `/advisories/${ADVISORY.id}/children`,
      409,
      apiError("advisory_not_applicable", "x"),
    );
    const { user, panel } = await openAdvisory();
    await user.click(
      within(panel).getByRole("button", { name: "Create hunts and vulnerabilities" }),
    );
    await user.click(within(panel).getByRole("button", { name: "Create work items" }));
    expect((await within(panel).findByRole("alert")).textContent).toContain(
      "The advisory is not Applicable",
    );
  });

  it("is read only for an auditor", async () => {
    const { panel } = await openAdvisory("applicable", ["auditor"]);
    await within(panel).findByText("Applicable");
    expect(within(panel).queryByRole("button")).toBeNull();
  });
});

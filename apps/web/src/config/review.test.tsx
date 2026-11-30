import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { capture, serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { requestedUrls } from "../shell/test/server";
import {
  asOf,
  COMPILED,
  impact,
  JUSTIFICATION,
  serveConfig,
  simulation,
  type ServeOptions,
} from "./test/fixtures";

/**
 * The review pages of a version (CF-030): the diff matrix with wider and narrower marked,
 * the text diff, the impact report (gainers, losers, counts; admins without read counts),
 * the simulation (PROD and the candidate side by side; admins counts only, no probe), the
 * evidence bundle with its exports and the as-of picker (auditors and platform admins).
 */
const main = () => screen.getByRole("main");

async function open(
  path: string,
  heading: string | RegExp,
  roles: string[],
  id: string,
  options: ServeOptions = {},
) {
  serveMe(roles, [], id);
  serveConfig(options);
  const rendered = await renderApp(path, { entityDrawer: false });
  await within(main()).findByRole("heading", { level: 1, name: heading });
  return rendered;
}

/**
 * The heading comes from the version itself, so the diff request may still be on its
 * way when it shows (seen under load in make check, AN-057): wait for the request.
 */
async function waitForRequestSince(before: number, urlPart: string) {
  await waitFor(() => {
    expect(requestedUrls.slice(before).some((url) => url.includes(urlPart))).toBe(true);
  });
}

describe("diff", { timeout: 20_000 }, () => {
  it("shows the role × action matrix and the per-type reads with their directions, and the text diff as words", async () => {
    await open(
      "/admin/access-config/rbac/versions/2/diff",
      "Version 2 against v1",
      ["soc_lead"],
      "pfrei",
    );
    expect(within(main()).getByText("2 wider, 1 narrower, 0 both", { exact: false })).toBeTruthy();
    const actions = within(main()).getByRole("table", { name: "Action scopes: role × action" });
    expect(within(actions).getByRole("columnheader", { name: "ticket.comment" })).toBeTruthy();
    const l1 = within(actions).getByRole("rowheader", { name: "SOC L1" }).closest("tr");
    const narrower = l1?.querySelector('[data-direction="narrower"]');
    expect(narrower?.textContent).toBe("Narrowerinvolvedbecomes↓work");
    const reads = within(main()).getByRole("table", { name: "Per-type reads: role × ticket type" });
    const l2 = within(reads).getByRole("rowheader", { name: "SOC L2" }).closest("tr");
    expect(l2?.querySelector('[data-direction="wider"]')?.textContent).toContain("no grant");
    expect(l2?.querySelector('[data-direction="wider"]')?.textContent).toContain("global");
    const other = within(main()).getByRole("table", { name: "Other changes" });
    expect(within(other).getByText("attributes.needToKnow.hr.grantedToTeams")).toBeTruthy();
    expect(within(main()).getByText("added:")).toBeTruthy();
    expect(within(main()).getByText("removed:")).toBeTruthy();
  });

  it("compares against another version from the URL", async () => {
    const before = requestedUrls.length;
    await open(
      "/admin/access-config/rbac/versions/2/diff?against=1",
      /Version 2/,
      ["auditor"],
      "auditor1",
    );
    await waitForRequestSince(before, "/diff?against=1");
  });

  it("says when the compiled rules are the same, once the diff has loaded under the page header", async () => {
    await open("/admin/access-config/rbac/versions/2/diff", /Version 2/, ["soc_lead"], "pfrei", {
      diff: { domain: "rbac", version: 2, againstVersion: 1, lines: [], text: [] },
    });
    expect(await within(main()).findByText("The compiled rules are the same.")).toBeTruthy();
  });
});

describe("impact report", { timeout: 20_000 }, () => {
  it("lists gainers and losers with the counts", async () => {
    await open(
      "/admin/access-config/rbac/versions/2/impact",
      "Impact report of version 2",
      ["auditor"],
      "auditor1",
      {
        impact: impact({
          people: [
            {
              userId: "pfrei",
              roleSet: ["soc_lead"],
              gained: [{ needToKnow: "hr" }],
              readChanges: [
                { ticketType: "incident", classification: "confidential", before: 9, after: 12 },
              ],
            },
            {
              userId: "avogel",
              roleSet: ["analyst_l1"],
              lost: [{ action: "ticket.read", ticketType: "firewall_request", scope: "global" }],
              readChanges: [],
            },
          ],
          totals: { peopleGaining: 1, peopleLosing: 1, largestReadChange: 3 },
          narrower: true,
        }),
      },
    );
    const gainers = await within(main()).findByRole("table", { name: "1 person gains" });
    expect(within(gainers).getByText("pfrei")).toBeTruthy();
    expect(within(gainers).getByText("need-to-know: hr")).toBeTruthy();
    const losers = within(main()).getByRole("table", { name: "1 person loses" });
    expect(within(losers).getByText("ticket.read on Firewall request (global)")).toBeTruthy();
    const reads = within(main()).getByRole("table", {
      name: "Work items readable before and after",
    });
    expect(within(reads).getByText("12")).toBeTruthy();
    expect(within(main()).queryByRole("button", { name: "Compute again" })).toBeNull();
  });

  it("a platform admin reads it without read counts and may compute it again", async () => {
    const compute = capture("post", "/config/rbac/versions/2/impact", 200, impact());
    const { user } = await open(
      "/admin/access-config/rbac/versions/2/impact",
      /Impact report/,
      ["platform_admin"],
      "admin2",
      {
        impact: impact({
          people: [{ userId: "pfrei", roleSet: ["soc_lead"], gained: [{ needToKnow: "hr" }] }],
          totals: { peopleGaining: 1, peopleLosing: 0 },
        }),
      },
    );
    expect(await within(main()).findByText(/without read counts/)).toBeTruthy();
    expect(within(main()).queryByText("Largest read change")).toBeNull();
    await user.click(within(main()).getByRole("button", { name: "Compute again" }));
    await waitFor(() => expect(compute.count()).toBe(1));
  });

  it("shows what a lint shadow report read, and the kind it could not cover", async () => {
    const digest = "3f9a1c2b7d4e" + "0".repeat(52);
    await open(
      "/admin/access-config/lint/versions/2/impact",
      "Impact report of version 2",
      ["auditor"],
      "auditor1",
      {
        impact: impact({
          domain: "lint",
          people: [],
          totals: { peopleGaining: 0, peopleLosing: 0 },
          wider: false,
          narrower: true,
          shadowCoverage: {
            contentDigest: digest,
            kinds: [
              {
                kind: "notebook",
                read: 40,
                notCovered: 2,
                reason: "notebook_chain_unknown",
              },
              { kind: "legacy_flow", read: 18 },
              { kind: "action_script", read: 12 },
            ],
          },
        }),
      },
    );
    const table = await within(main()).findByRole("table", {
      name: "Content items in PROD per kind",
    });
    const gap = within(table).getByRole("row", { name: /Notebook/ });
    expect(within(gap).getByText("40")).toBeTruthy();
    expect(within(gap).getByText("2")).toBeTruthy();
    expect(
      within(gap).getByText("A connector version in PROD names no notebook a bank rule can read."),
    ).toBeTruthy();
    const scripts = within(table).getByRole("row", { name: /Connector action script/ });
    expect(within(scripts).getByText("12")).toBeTruthy();
    expect(within(scripts).getByText("None")).toBeTruthy();
    expect(within(main()).getByText(/2 items in PROD could not be covered/)).toBeTruthy();
    const short = within(main()).getByText("3f9a1c2b7d4e");
    expect(short.getAttribute("title")).toBe(digest);
  });

  it("shows no coverage for a domain without a shadow report", async () => {
    await open(
      "/admin/access-config/rbac/versions/2/impact",
      "Impact report of version 2",
      ["auditor"],
      "auditor1",
    );
    await within(main()).findByRole("table", { name: "1 person gains" });
    expect(within(main()).queryByText("Content the shadow report read")).toBeNull();
  });

  it("explains a version without a report", async () => {
    await open(
      "/admin/access-config/rbac/versions/3/impact",
      /Impact report/,
      ["soc_lead"],
      "pfrei",
      {
        impact: () => undefined,
      },
    );
    expect(
      await within(main()).findByText("There is no impact report for this version yet."),
    ).toBeTruthy();
  });
});

describe("simulation", { timeout: 20_000 }, () => {
  it("shows PROD and the candidate side by side for an auditor, with a probe", async () => {
    const simulate = capture(
      "post",
      "/config/rbac/simulations",
      200,
      simulation({
        ticketProbe: {
          ticketId: "SEC-INC-48213",
          decisions: [
            {
              action: "ticket.read",
              prodAllowed: true,
              prodReason: "allowed_masked",
              otherAllowed: true,
              otherReason: "allowed",
            },
          ],
        },
      }),
    );
    const { user } = await open(
      "/admin/access-config/rbac/simulation",
      "What would this person see and do",
      ["auditor"],
      "auditor1",
    );
    await user.type(within(main()).getByLabelText("Person (user id)"), "pfrei");
    await user.click(within(main()).getByRole("checkbox", { name: "SOC lead" }));
    await user.type(
      within(main()).getByRole("textbox", { name: "Work item to probe (optional)" }),
      "SEC-INC-48213",
    );
    await user.click(within(main()).getByRole("button", { name: "Simulate" }));
    await waitFor(() => expect(simulate.count()).toBe(1));
    expect(simulate.bodies[0]).toEqual({
      userId: "pfrei",
      roles: ["soc_lead"],
      version: "candidate",
      ticketId: "SEC-INC-48213",
    });
    const types = await within(main()).findByRole("table", { name: "Per ticket type" });
    expect(within(types).getByText("Differs")).toBeTruthy();
    expect(
      within(types).getByText("6 internal, 9 confidential, 1 CID masked, 0 CID revealed"),
    ).toBeTruthy();
    const probe = within(main()).getByRole("table", { name: "Decisions on SEC-INC-48213" });
    expect(within(probe).getByText("Allowed (allowed_masked)")).toBeTruthy();
  });

  it("a platform admin simulates counts only and cannot probe a work item", async () => {
    const simulate = capture(
      "post",
      "/config/rbac/simulations",
      200,
      simulation({ countsOnly: true }),
    );
    const { user } = await open(
      "/admin/access-config/rbac/simulation",
      /What would/,
      ["platform_admin"],
      "admin2",
    );
    expect(within(main()).queryByRole("textbox", { name: /Work item/ })).toBeNull();
    await user.type(within(main()).getByLabelText("Person (user id)"), "pfrei");
    await user.selectOptions(
      within(main()).getByRole("combobox", { name: "Compare PROD with" }),
      "2",
    );
    await user.click(within(main()).getByRole("button", { name: "Simulate" }));
    await waitFor(() => expect(simulate.count()).toBe(1));
    expect(simulate.bodies[0]).toEqual({ userId: "pfrei", version: 2 });
  });

  it("checks the person before anything is sent", async () => {
    const simulate = capture("post", "/config/rbac/simulations", 200, simulation());
    const { user } = await open(
      "/admin/access-config/rbac/simulation",
      /What would/,
      ["auditor"],
      "auditor1",
    );
    await user.type(within(main()).getByLabelText("Person (user id)"), "P Frei");
    await user.click(within(main()).getByRole("button", { name: "Simulate" }));
    expect(within(main()).getByText("Enter a user id, for example pfrei.")).toBeTruthy();
    expect(simulate.count()).toBe(0);
  });

  it("shows the 404 of a probe the caller cannot read", async () => {
    capture("post", "/config/rbac/simulations", 404, { code: "not_found", message: "x" });
    const { user } = await open(
      "/admin/access-config/rbac/simulation",
      /What would/,
      ["soc_lead"],
      "pfrei",
    );
    await user.type(within(main()).getByLabelText("Person (user id)"), "avogel");
    await user.type(within(main()).getByRole("textbox", { name: /Work item/ }), "FW-REQ-31402");
    await user.click(within(main()).getByRole("button", { name: "Simulate" }));
    expect(await within(main()).findByText("Not found.")).toBeTruthy();
  });
});

describe("evidence and as-of", { timeout: 20_000 }, () => {
  it("shows the bundle to an auditor with the exports", async () => {
    await open(
      "/admin/access-config/rbac/versions/2/evidence",
      "Evidence bundle of version 2",
      ["auditor"],
      "auditor1",
    );
    expect(await within(main()).findAllByText(JUSTIFICATION)).not.toHaveLength(0);
    expect(within(main()).getByText(COMPILED.v2)).toBeTruthy();
    expect(within(main()).getByText(/sbrunner: approve/)).toBeTruthy();
    expect(within(main()).getByText(/Promotion: v1 → v2 by admin2/)).toBeTruthy();
    expect(within(main()).getByRole("link", { name: "Download JSON" }).getAttribute("href")).toBe(
      "/api/v1/config/rbac/versions/2/evidence/export?format=json",
    );
    expect(
      within(main()).getByRole("link", { name: "Open the printable page" }).getAttribute("href"),
    ).toBe("/api/v1/config/rbac/versions/2/evidence/export?format=html");
  });

  it("is not read for a SOC lead", async () => {
    const before = requestedUrls.length;
    await open(
      "/admin/access-config/rbac/versions/2/evidence",
      /Evidence bundle/,
      ["soc_lead"],
      "pfrei",
    );
    expect(
      within(main()).getByText("The evidence bundle is for auditors and platform admins."),
    ).toBeTruthy();
    expect(requestedUrls.slice(before).some((url) => url.includes("/evidence"))).toBe(false);
  });

  it("an auditor asks who could do what at a time", async () => {
    const { user } = await open(
      "/admin/access-config/rbac/as-of",
      "Rules in force at a time",
      ["auditor"],
      "auditor1",
      {
        asOf: asOf({
          access: {
            userId: "avogel",
            ticketId: "FW-REQ-31402",
            facts: {
              userId: "avogel",
              eligibleRoles: ["analyst_l1"],
              rolesSource: "recorded",
              rolesRecordedAt: "2026-11-01T08:00:00Z",
              groupIds: ["soc-l1"],
              clearance: "confidential",
              groupsSource: "directory_cache",
            },
            decisions: [
              { action: "ticket.read", allowed: true, reason: "allowed", roleSet: ["analyst_l1"] },
            ],
            itemFactsAt: "2026-11-03T10:00:00Z",
          },
        }),
      },
    );
    const before = requestedUrls.length;
    await user.type(within(main()).getByRole("textbox", { name: "Person (user id)" }), "avogel");
    await user.type(within(main()).getByRole("textbox", { name: "Work item id" }), "FW-REQ-31402");
    await user.click(within(main()).getByRole("button", { name: "Ask" }));
    expect(await within(main()).findByText("avogel on FW-REQ-31402")).toBeTruthy();
    expect(within(main()).getByText("SOC L1 (recorded)")).toBeTruthy();
    const asked = requestedUrls.slice(before).find((url) => url.includes("/as-of"));
    expect(asked).toMatch(/userId=avogel&ticketId=FW-REQ-31402/);
  });

  it("a platform admin sees the version in force, never a person question", async () => {
    const { user } = await open(
      "/admin/access-config/rbac/as-of",
      /Rules in force/,
      ["platform_admin"],
      "admin2",
    );
    expect(within(main()).queryByRole("textbox", { name: "Person (user id)" })).toBeNull();
    await user.click(within(main()).getByRole("button", { name: "Ask" }));
    expect(await within(main()).findByText(/Baseline: v1 by vibesoar/)).toBeTruthy();
  });
});

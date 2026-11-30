import { operations } from "@vibesoar/contracts-ts";
import { screen, within } from "@testing-library/react";
import { http, HttpResponse, type JsonBodyType } from "msw";
import { describe, expect, it } from "vitest";

import { capture, serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { apiUrl, requestedUrls, server } from "../shell/test/server";

const main = () => screen.getByRole("main");

const BUILTIN = (operations["listLayerBackends"]?.response as JsonBodyType[])[0];
const DATABRICKS = operations["getLayerBackend"]?.response as {
  backend: Record<string, unknown>;
};

function serveExternal(active = true): void {
  const detail = {
    ...DATABRICKS,
    backend: { ...DATABRICKS.backend, active },
  } as JsonBodyType;
  server.use(
    http.get(apiUrl("/layers/backends"), () =>
      HttpResponse.json([BUILTIN, { ...DATABRICKS.backend, active }] as JsonBodyType),
    ),
    http.get(apiUrl("/layers/backends/databricks"), () => HttpResponse.json(detail)),
  );
}

/**
 * Opens Admin → Layers against MSW (LY-021). The tests cover who sees it (platform admins,
 * SOC leads, auditors; everyone else nothing and no request), what it shows (backend; Bronze,
 * Silver and Gold under their names with the counts per source, retention, seals, gaps and
 * Bronze per day; an external backend's shipping, reports and activation history),
 * deactivation (platform admins only, a reason, an optional but valid justification) and
 * response validation.
 */
async function open(roles: string[], id = "admin2") {
  serveMe(roles, [], id);
  return renderApp("/admin/layers", { entityDrawer: false });
}

/** The buttons, without the windows' own collapse and open-over-the-page controls (NB-070). */
function buttonsBesideTheWindowControls(scope: HTMLElement): (string | null)[] {
  return within(scope)
    .queryAllByRole("button")
    .filter(
      (button) => !/^(Collapse|Expand|Open|Restore) /.test(button.getAttribute("aria-label") ?? ""),
    )
    .map((button) => button.textContent);
}

function layerRequests(since: number): string[] {
  return requestedUrls.slice(since).filter((url) => url.includes("/api/v1/layers"));
}

describe("who sees Admin → Layers", { timeout: 20_000 }, () => {
  it.each([["analyst_l1"], ["analyst_l2"], ["incident_responder"], ["approver"], ["employee"]])(
    "%s gets no access and nothing is requested",
    async (role) => {
      const since = requestedUrls.length;
      await open([role]);
      expect((await within(main()).findByRole("alert")).textContent).toMatch(
        /Only platform admins, the SOC lead and auditors/,
      );
      expect(layerRequests(since)).toEqual([]);
    },
  );

  it.each([["soc_lead"], ["auditor"]])(
    "%s reads it without any control to change anything",
    async (role) => {
      serveExternal();
      await open([role], "kzimmermann");
      await within(main()).findByRole("region", { name: "Backend in use" });
      await within(main()).findByRole("article", { name: "Backend databricks" });
      expect(within(main()).getByText(/Read only: only platform admins/)).toBeTruthy();
      expect(within(main()).queryByRole("button", { name: /Deactivate/ })).toBeNull();
      expect(
        within(main()).getByText("A platform admin can deactivate this backend at once."),
      ).toBeTruthy();
      const reportCasesDisclosure = "Cases";
      const mutatingControls = buttonsBesideTheWindowControls(main()).filter(
        (text) => text !== reportCasesDisclosure,
      );
      expect(mutatingControls).toEqual([]);
      expect(main().querySelectorAll("form, textarea, input, select")).toHaveLength(0);
    },
  );
});

describe("what Admin → Layers shows", { timeout: 20_000 }, () => {
  it("the backend, retention, counts per layer and source, seals and Bronze per day", async () => {
    await open(["platform_admin"]);
    const backends = await within(main()).findByRole("table", { name: "Layer backends" });
    const builtin = within(backends)
      .getByRole("rowheader", { name: /builtin/ })
      .closest("tr");
    expect(builtin?.textContent).toMatch(/\(built in\).*Active.*Bronze copy, Bronze read/);
    expect(builtin?.textContent).toContain("Client data (CID)");
    expect(builtin?.textContent).toContain("Local, nothing is shipped");

    const retention = within(main()).getByRole("region", { name: "Retention" });
    expect(retention.textContent).toMatch(/Items not linked to a work item14 days/);
    expect(retention.textContent).toMatch(/Items of linked signalsAs long as the work item/);
    expect(retention.textContent).toMatch(/Canary items2 days/);
    expect(retention.textContent).toMatch(/Seals10 years/);
    expect(retention.textContent).toMatch(/Budget per source and day2 GB/);

    const bronze = within(main()).getByRole("region", { name: "Bronze" });
    const silver = within(main()).getByRole("region", { name: "Silver" });
    const gold = within(main()).getByRole("region", { name: "Gold" });
    const sources = within(bronze).getByRole("table", { name: /Bronze items per source/ });
    const xdr = within(sources).getByRole("rowheader", { name: "defender-xdr" }).closest("tr");
    expect(xdr?.textContent).toContain("12,400");
    expect(xdr?.textContent).toContain("12.1 MB");
    const silverXdr = within(within(silver).getByRole("table", { name: /Silver per source/ }))
      .getByRole("rowheader", { name: "defender-xdr" })
      .closest("tr");
    const counts = (row: Element | null | undefined) =>
      Object.fromEntries(
        [...(row?.querySelectorAll("[data-count]") ?? [])].map((cell) => [
          cell.getAttribute("data-count"),
          cell.textContent,
        ]),
      );
    expect(counts(silverXdr)).toEqual({
      signals: "11,950",
      ignored: "430",
      rejected: "20",
      duplicates: "0",
    });
    const goldXdr = within(within(gold).getByRole("table", { name: /Gold per source/ }))
      .getByRole("rowheader", { name: "defender-xdr" })
      .closest("tr");
    expect(counts(goldXdr)).toEqual({ opened: "3", joined: "41" });
    const portal = within(sources).getByRole("rowheader", { name: "portal" }).closest("tr");
    expect(portal?.textContent).toContain("Not recorded in Bronze");

    const seals = within(main()).getByRole("region", { name: "Seals and integrity" });
    expect(seals.querySelector('[data-fact="sealed"] dd')?.textContent).toBe("24");
    expect(seals.querySelector('[data-fact="verified"] dd')?.textContent).toBe("24");
    expect(seals.querySelector('[data-fact="failed"] dd')?.textContent).toBe("0");
    expect(seals.querySelector('[data-fact="evidence"] dd')?.textContent).toBe("17");
    expect(seals.textContent).toContain("No check failed in the window.");

    expect(within(main()).getByRole("region", { name: "Gaps" }).textContent).toContain("No gaps.");
    const daily = await within(main()).findByRole("table", { name: /Bronze per source and day/ });
    expect(within(daily).getByRole("rowheader", { name: "2026-11-01" })).toBeTruthy();
    expect(daily.textContent).toContain("11,950 emitted, 430 ignored, 20 rejected, 0 duplicates");
    expect(
      await within(main()).findByText(/No external backend\. Bronze and Silver stay/),
    ).toBeTruthy();
  });

  it("names the layer each part counts: Bronze, Silver and Gold headings (BD-007)", async () => {
    await open(["auditor"]);
    await within(main()).findByRole("region", { name: "Gold" });
    const h2 = within(main())
      .getAllByRole("heading", { level: 2 })
      .map((h) => h.textContent);
    expect(h2).toEqual(["Backend in use", "Bronze", "Silver", "Gold", "External backend"]);
    const bronze = within(main()).getByRole("region", { name: "Bronze" });
    expect(bronze.textContent).toContain("What the connectors fetched, as the product sent it.");
    expect(
      within(bronze)
        .getAllByRole("heading", { level: 3 })
        .map((h) => h.textContent),
    ).toEqual([
      "Bronze items per source",
      "Items per source and UTC day",
      "Bronze per source and day",
      "Retention",
      "Seals and integrity",
      "Gaps",
    ]);
    expect(within(main()).getByRole("region", { name: "Silver" }).textContent).toContain(
      "What KNOTS made of it",
    );
    expect(within(main()).getByRole("region", { name: "Gold" }).textContent).toContain(
      "What people work on and what KNOTS decided",
    );
  });

  it("asks for the Bronze stats of the last 7 UTC days", async () => {
    const since = requestedUrls.length;
    await open(["soc_lead"]);
    await within(main()).findByRole("table", { name: /Bronze per source and day/ });
    const stats = layerRequests(since).find((url) => url.includes("/layers/bronze/stats"));
    const params = new URL(stats ?? "http://x").searchParams;
    const from = Date.parse(params.get("from") ?? "");
    const to = Date.parse(params.get("to") ?? "");
    expect((to - from) / 86_400_000).toBe(7);
    expect(new Date(to).getUTCHours()).toBe(0);
  });

  it("an external backend: shipping, conformance report and activation history", async () => {
    serveExternal();
    await open(["platform_admin"]);
    const backend = await within(main()).findByRole("article", { name: "Backend databricks" });
    const shipping = await within(backend).findByRole("table", { name: /Shipping to databricks/ });
    expect(within(shipping).getByRole("rowheader", { name: "defender-xdr" })).toBeTruthy();
    const report = backend.querySelector("[data-report]");
    expect(report?.textContent).toMatch(/Passed.*Adapter 1\.0\.0, run in this deployment/);
    expect(report?.textContent).toContain("10 of 10 cases passed");
    expect(report?.textContent).toContain("signature verified");
    const history = within(backend).getByRole("table", { name: /Activations and deactivations/ });
    expect(history.textContent).toContain(
      "admin2 activated it; admin1 uploaded the report; lmeier approved for the owner",
    );
    expect(history.textContent).toContain("outsourcing assessment in bank change CHG-48293");
  });

  it("flags failed seal checks, budget drops and gaps", async () => {
    const status = operations["getLayers"]?.response as Record<string, unknown>;
    server.use(
      http.get(apiUrl("/layers"), () =>
        HttpResponse.json({
          ...status,
          seals: {
            sealedHours: 24,
            verifiedHours: 22,
            failedHours: 2,
            lastSealedAt: "2026-11-02T10:07:00Z",
          },
          integrityFailures: 1,
          gaps: [
            { backendId: "databricks", sourceId: "defender-xdr", day: "2026-11-01", count: 12 },
          ],
        } as JsonBodyType),
      ),
    );
    await open(["auditor"]);
    const seals = await within(main()).findByRole("region", { name: "Seals and integrity" });
    expect(seals.textContent).toContain("A check failed.");
    const gaps = within(main()).getByRole("table", { name: /Gaps per backend/ });
    expect(gaps.textContent).toMatch(/2026-11-01databricksdefender-xdr12/);
  });

  it("shows the Bronze items still awaiting their outcome (NB-024)", async () => {
    const stats = operations["getBronzeStats"]?.response as { days: Record<string, unknown>[] };
    const [day] = stats.days;
    server.use(
      http.get(apiUrl("/layers/bronze/stats"), () =>
        HttpResponse.json({
          ...stats,
          days: [{ ...day, items: 12403, awaitingOutcome: 3 }],
        } as JsonBodyType),
      ),
    );
    await open(["auditor"]);
    const daily = await within(main()).findByRole("table", { name: /Bronze per source and day/ });
    expect(daily.textContent).toContain(
      "11,950 emitted, 430 ignored, 20 rejected, 0 duplicates, 3 awaiting their outcome",
    );
  });

  it("refuses an answer that breaks the contract", async () => {
    server.use(
      http.get(apiUrl("/layers"), () =>
        HttpResponse.json({ bronzeEnabled: "yes" } as JsonBodyType),
      ),
    );
    await open(["platform_admin"]);
    const alert = await within(main()).findByRole("alert");
    expect(alert.textContent).toContain("The server sent an answer KNOTS could not read.");
  });
});

describe("deactivate an external backend", { timeout: 20_000 }, () => {
  it("needs a reason; the justification is optional but checked", async () => {
    serveExternal();
    const deactivate = capture("post", "/layers/backends/databricks/deactivate", 200, {
      ...DATABRICKS,
      backend: { ...DATABRICKS.backend, active: false },
    } as JsonBodyType);
    const { user } = await open(["platform_admin"]);
    await user.click(await within(main()).findByRole("button", { name: "Deactivate databricks" }));
    const dialog = screen.getByRole("dialog", { name: "Deactivate the backend databricks" });
    const submit = within(dialog).getByRole("button", { name: "Deactivate now" });
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    await user.type(within(dialog).getByLabelText("Reason (required)"), "Lakehouse outage");
    expect((submit as HTMLButtonElement).disabled).toBe(false);
    const justification = within(dialog).getByLabelText("Justification (optional)");
    await user.type(justification, "too short");
    expect(within(dialog).getByText("Write at least 20 characters.")).toBeTruthy();
    expect(justification.getAttribute("aria-invalid")).toBe("true");
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    await user.type(justification, " for the bank, incident INC-77");
    expect((submit as HTMLButtonElement).disabled).toBe(false);
    await user.click(submit);
    expect(await screen.findByText("databricks is deactivated.")).toBeTruthy();
    expect(deactivate.bodies).toEqual([
      {
        reason: "Lakehouse outage",
        justification: "too short for the bank, incident INC-77",
      },
    ]);
  });

  it("explains a refusal from its reason code, never the message", async () => {
    serveExternal();
    capture("post", "/layers/backends/databricks/deactivate", 409, {
      code: "conflict",
      message: "secret internal detail",
      details: { reason: "not_active" },
    });
    const { user } = await open(["platform_admin"]);
    await user.click(await within(main()).findByRole("button", { name: "Deactivate databricks" }));
    const dialog = screen.getByRole("dialog");
    await user.type(within(dialog).getByLabelText("Reason (required)"), "Outage");
    await user.click(within(dialog).getByRole("button", { name: "Deactivate now" }));
    const alert = await within(dialog).findByRole("alert");
    expect(alert.textContent).toBe("The backend is not active any more.");
    expect(dialog.textContent).not.toContain("secret internal detail");
  });

  it("is not offered for an inactive backend", async () => {
    serveExternal(false);
    await open(["platform_admin"]);
    await within(main()).findByRole("article", { name: "Backend databricks" });
    await within(main()).findByRole("table", { name: /Activations and deactivations/ });
    expect(within(main()).queryByRole("button", { name: /Deactivate/ })).toBeNull();
  });
});

import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { capture, serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { apiUrl, requestedUrls, server } from "../shell/test/server";
import {
  connectorRequests,
  definition,
  ENDPOINT_DEFINITION,
  serveConnectors,
  STOP_ID,
  XDR,
} from "./test/fixtures";

const main = () => screen.getByRole("main");

async function open(
  path: string,
  roles: string[],
  id = "admin2",
  definitions?: Record<string, unknown>[],
) {
  serveMe(roles, [], id);
  serveConnectors({ caller: id, ...(definitions === undefined ? {} : { definitions }) });
  return renderApp(path, { entityDrawer: false });
}

const MUTATING = [
  "Sync from repository",
  "Stop at once",
  "Resume",
  "Mark degraded",
  /^Roll back/,
  "Deploy to TEST",
  "Promote to PROD",
  "Run the tests again",
  "Run all checks and scenarios on TEST",
  "Approve as owner",
];

function mutatingButtons(): string[] {
  return within(main())
    .queryAllByRole("button")
    .map((button) => button.textContent ?? "")
    .filter((text) =>
      MUTATING.some((name) => (typeof name === "string" ? text === name : name.test(text))),
    );
}

describe("access", { timeout: 20_000 }, () => {
  it.each([["analyst_l1"], ["analyst_l2"], ["incident_responder"], ["approver"], ["employee"]])(
    "%s sees no connectors and none are requested",
    async (role) => {
      const since = requestedUrls.length;
      const listThatRedirectsToPlatformCapabilities = "/admin/connectors";
      await open(listThatRedirectsToPlatformCapabilities, [role]);
      expect((await within(main()).findByRole("alert")).textContent).toMatch(
        /Platform admins, SOC leads and internal audit/,
      );
      expect(within(main()).queryByRole("table")).toBeNull();
      expect(connectorRequests(since)).toEqual([]);
    },
  );

  it("an analyst gets no access on a connector or an action either", async () => {
    for (const path of [
      `/admin/connectors/${XDR}`,
      `/admin/connectors/defender-endpoint/actions/endpoint.isolate`,
    ]) {
      const since = requestedUrls.length;
      const { unmount } = await open(path, ["analyst_l2"]);
      expect((await within(main()).findByRole("alert")).textContent).toMatch(/no access/);
      expect(connectorRequests(since)).toEqual([]);
      unmount();
    }
  });

  it("the auditor reads everything and sees no mutating control", async () => {
    const list = await open("/admin/connectors", ["auditor"], "auditor1");
    await within(main()).findByRole("heading", { level: 1, name: "Capabilities" });
    expect(within(main()).getByText(/^Read only/)).toBeTruthy();
    expect(mutatingButtons()).toEqual([]);
    list.unmount();

    const page = await open(`/admin/connectors/${XDR}`, ["auditor"], "auditor1");
    await within(main()).findByRole("heading", { level: 1, name: /Defender XDR/ });
    await within(main()).findByRole("heading", { name: "How KNOTS calls it" });
    const evidenceLookUp = within(main()).getByRole("heading", {
      name: "Which version was in force",
    });
    expect(evidenceLookUp).toBeTruthy();
    expect(mutatingButtons()).toEqual([]);
    page.unmount();

    await open(`/admin/connectors/${XDR}/versions/2`, ["auditor"], "auditor1");
    await within(main()).findByRole("heading", { name: "Promotion gate" });
    expect(within(main()).getByRole("link", { name: "Evidence for internal audit" })).toBeTruthy();
    expect(mutatingButtons()).toEqual([]);
  });

  it("the SOC lead sees mark degraded and stop only", async () => {
    const page = await open(`/admin/connectors/${XDR}`, ["analyst_l2", "soc_lead"], "pfrei");
    await within(main()).findByRole("heading", { level: 1, name: /Defender XDR/ });
    expect(mutatingButtons().sort()).toEqual(["Mark degraded", "Stop at once"]);
    page.unmount();

    const list = await open("/admin/connectors", ["soc_lead"], "pfrei");
    await within(main()).findByRole("heading", { level: 1, name: "Capabilities" });
    expect(mutatingButtons()).toEqual([]);
    list.unmount();

    await open(`/admin/connectors/${XDR}/versions/2`, ["soc_lead"], "pfrei");
    await within(main()).findByRole("heading", { name: "Promotion gate" });
    expect(mutatingButtons()).toEqual([]);
    expect(within(main()).queryByRole("link", { name: "Evidence for internal audit" })).toBeNull();
  });

  it("the platform admin manages", async () => {
    await open(`/admin/connectors/${XDR}`, ["platform_admin"]);
    await within(main()).findByRole("heading", { level: 1, name: /Defender XDR/ });
    expect(mutatingButtons().sort()).toEqual(["Mark degraded", "Stop at once"]);
  });
});

describe("the list (Platform › Capabilities since NB-070)", { timeout: 20_000 }, () => {
  it("shows the emergency stop banner on the list", async () => {
    await open("/admin/connectors", ["auditor"], "auditor1", [
      definition({
        stopped: { stoppedBy: "pfrei", stoppedAt: "2026-11-03T10:00:00Z", activationId: STOP_ID },
      }),
      ENDPOINT_DEFINITION,
    ]);
    const banner = await within(main()).findByText(/defender-xdr is stopped/);
    expect(banner.closest("[data-banner]")?.textContent).toContain("Stopped by pfrei");
  });
});

describe("the connector page", { timeout: 20_000 }, () => {
  it("shows how KNOTS calls it: GET …/alerts_v2 with next-link paging, the mapping and the slot", async () => {
    await open(`/admin/connectors/${XDR}`, ["platform_admin"]);
    const calls = await within(main()).findByRole("region", { name: "How KNOTS calls it" });
    const table = await within(calls).findByRole("table", { name: "Named requests" });
    const alerts = table.querySelector('[data-request="alerts_v2"]') as HTMLElement;
    expect(within(alerts).getByText("GET …/alerts_v2")).toBeTruthy();
    expect(alerts.textContent).toContain("Next-link paging (keeps since, until, skip, top)");
    expect(alerts.textContent).toContain("Read");
    expect(alerts.textContent).toContain("events");
    expect(calls.textContent).toContain("Bearer token, slot api-token (mapped)");
    const mapping = within(calls).getByRole("table", {
      name: "Event mapping of request alerts_v2",
    });
    expect(within(mapping).getByRole("rowheader", { name: "occurredAt" })).toBeTruthy();
    expect(mapping.textContent).toContain("/@knots.event/occurredAt");
    const readOnlyYaml = within(calls).getByRole("region", {
      name: `connectors/${XDR}/connector.yaml`,
    });
    expect(readOnlyYaml).toBeTruthy();
  });

  it("never renders a base path outside the YAML, nor an instance URL", async () => {
    await open(`/admin/connectors/${XDR}`, ["platform_admin"]);
    const calls = await within(main()).findByRole("region", { name: "How KNOTS calls it" });
    const table = await within(calls).findByRole("table", { name: "Named requests" });
    expect(table.textContent).not.toContain("/graph/defender-xdr");
    expect(main().textContent).not.toMatch(/https?:\/\//);
  });

  it("lists every version and links the TEST diff", async () => {
    await open(`/admin/connectors/${XDR}`, ["platform_admin"]);
    const versions = await within(main()).findByRole("table", { name: /Every version/ });
    expect(within(versions).getAllByRole("row")).toHaveLength(4);
    expect(versions.textContent).toContain("Shipped baseline");
    const compare = within(main()).getByRole("link", { name: "Compare with PROD" });
    expect(compare.getAttribute("href")).toBe(
      `/admin/connectors/${XDR}/versions/2?against=prod#changes`,
    );
  });

  it("stops at once with a reason", async () => {
    const { user } = await open(`/admin/connectors/${XDR}`, ["soc_lead"], "pfrei");
    const stop = capture("post", `/connectors/${XDR}/emergency-stop`, 200, definition());
    await user.click(await within(main()).findByRole("button", { name: "Stop at once" }));
    const dialog = await screen.findByRole("dialog", { name: /Stop defender-xdr/ });
    const submit = within(dialog).getByRole("button", { name: "Stop at once" });
    expect(submit).toHaveProperty("disabled", true);
    await user.type(
      within(dialog).getByRole("textbox", { name: "Reason" }),
      "Unexpected writes seen",
    );
    await user.click(submit);
    await waitFor(() => expect(stop.bodies).toEqual([{ reason: "Unexpected writes seen" }]));
  });

  it("resume is refused for the person who stopped, and offered to another", async () => {
    const stopped = definition({
      stopped: { stoppedBy: "pfrei", stoppedAt: "2026-11-03T10:00:00Z", activationId: STOP_ID },
    });
    const own = await open(`/admin/connectors/${XDR}`, ["soc_lead"], "pfrei", [stopped]);
    const resume = await within(main()).findByRole("button", { name: "Resume" });
    expect(resume).toHaveProperty("disabled", true);
    expect(main().textContent).toContain("You stopped this connector: another person resumes it.");
    own.unmount();

    const { user } = await open(`/admin/connectors/${XDR}`, ["platform_admin"], "admin2", [
      stopped,
    ]);
    const body = capture("post", `/connectors/${XDR}/resume`, 200, definition());
    await user.click(await within(main()).findByRole("button", { name: "Resume" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(
      within(dialog).getByRole("textbox", { name: "Reason" }),
      "Checked with the vendor",
    );
    await user.click(within(dialog).getByRole("button", { name: "Resume" }));
    await waitFor(() =>
      expect(body.bodies).toEqual([
        { stopActivationId: STOP_ID, reason: "Checked with the vendor" },
      ]),
    );
  });

  it("offers the rollback from a degraded PROD version to platform admins only", async () => {
    const degraded = definition({
      prod: { connectorId: XDR, version: 2, status: "degraded" },
      test: null,
      rollbackVersion: 1,
    });
    const lead = await open(`/admin/connectors/${XDR}`, ["soc_lead"], "pfrei", [degraded]);
    await within(main()).findByRole("heading", { level: 1, name: /Defender XDR/ });
    expect(within(main()).queryByRole("button", { name: /Roll back/ })).toBeNull();
    expect(within(main()).queryByRole("button", { name: "Mark degraded" })).toBeNull();
    lead.unmount();

    const { user } = await open(`/admin/connectors/${XDR}`, ["platform_admin"], "admin2", [
      degraded,
    ]);
    const body = capture("post", `/connectors/${XDR}/rollback`, 200, definition());
    await user.click(await within(main()).findByRole("button", { name: "Roll back to v1" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByRole("textbox", { name: "Reason" }), "Canary failed");
    await user.click(within(dialog).getByRole("button", { name: "Roll back" }));
    await waitFor(() =>
      expect(body.bodies).toEqual([{ fromVersion: 2, toVersion: 1, reason: "Canary failed" }]),
    );
  });

  it("explains a refusal from details.reason, never the server's message", async () => {
    const { user } = await open(`/admin/connectors/${XDR}`, ["platform_admin"]);
    server.use(
      http.post(apiUrl(`/connectors/${XDR}/versions/1/mark-degraded`), () =>
        HttpResponse.json(
          {
            code: "conflict",
            message: "<b>secret detail</b>",
            details: { reason: "already_degraded" },
          },
          { status: 409 },
        ),
      ),
    );
    await user.click(await within(main()).findByRole("button", { name: "Mark degraded" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByRole("textbox", { name: "Reason" }), "Load refused twice");
    await user.click(within(dialog).getByRole("button", { name: "Mark degraded" }));
    expect((await within(dialog).findByRole("alert")).textContent).toBe(
      "The version is degraded already.",
    );
    expect(document.body.textContent).not.toContain("secret detail");
  });

  it("answers which version was in force, for internal audit", async () => {
    const { user } = await open(`/admin/connectors/${XDR}`, ["auditor"], "auditor1");
    const input = await within(main()).findByLabelText("Point in time");
    await user.type(input, "2026-11-02T10:00");
    await user.click(within(main()).getByRole("button", { name: "Look up" }));
    expect((await within(main()).findByText(/Version 1 was in force/)).textContent).toContain(
      "shipped baseline of knots",
    );
  });
});

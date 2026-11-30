import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiError, capture, serveMe, serveTicket } from "../findings/test/helpers";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { C2, ctiAttribute, indicator, run } from "./test/fixtures";

/**
 * "Report sighting" on an incident (AN-036, ADR 0030 CT6): the preview of the exact JSON,
 * the request, each state of a sighting (waiting for approval, published, not confirmed
 * after read-back, refused with its reason), and that a CTI outage degrades only this
 * panel (NFR-12). Fictional world: SEC-INC-48213, the C2 203.0.113.47, cti-mock.
 */
const INCIDENT = {
  id: "SEC-INC-48213",
  type: "incident",
  title: "Malware contained on LAPTOP-ZH-0412",
  state: "contained",
  priority: "high",
  classification: "confidential",
};
const C2_IP = "ip:203.0.113.47";
const SIGHTING = "sighting--7b1e2c3d-4f5a-5b6c-8d7e-9f0a1b2c3d4e";
const BANK = "identity--1b3d5f70-9a2c-5e4b-8d6f-0a1c3e5b7d90";
const SHA = "c".repeat(64);
const AMBER_REFS = [
  "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
  "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
];

function envelope(extra: Record<string, unknown> = {}) {
  return {
    objects: [
      {
        type: "identity",
        spec_version: "2.1",
        id: BANK,
        name: "Example Privatbank AG",
        identity_class: "organization",
        created: "2026-10-28T06:00:00.000Z",
        modified: "2026-10-28T06:00:00.000Z",
        object_marking_refs: AMBER_REFS,
      },
      {
        type: "sighting",
        spec_version: "2.1",
        id: SIGHTING,
        created: "2026-10-27T07:42:00.000Z",
        modified: "2026-10-27T07:44:00.000Z",
        sighting_of_ref: C2,
        created_by_ref: BANK,
        where_sighted_refs: [BANK],
        count: 3,
        first_seen: "2026-10-27T07:41:00.000Z",
        last_seen: "2026-10-27T07:44:00.000Z",
        object_marking_refs: AMBER_REFS,
        ...extra,
      },
    ],
  };
}

function preview(extra: Record<string, unknown> = {}) {
  return {
    ticketId: INCIDENT.id,
    instanceId: "cti-mock",
    collectionId: "f2f265ab-38aa-5470-bad4-875f14209a37",
    indicatorId: C2,
    sightingId: SIGHTING,
    tlp: "amber",
    markingRefs: AMBER_REFS,
    count: 3,
    firstSeen: "2026-10-27T07:41:00Z",
    lastSeen: "2026-10-27T07:44:00Z",
    envelope: envelope(extra),
    envelopeSha256: SHA,
  };
}

function actionRun(overrides: Record<string, unknown>) {
  const { params, ...rest } = run({});
  return {
    ...rest,
    params,
    ticketId: INCIDENT.id,
    dryRun: false,
    targets: [],
    targetDetails: [],
    ...overrides,
  };
}

interface World {
  indicators?: Record<string, unknown>[];
  runs?: Record<string, unknown>[];
  entityStatus?: number;
}

/** The incident whose network section names the C2, and the C2's CTI attribute. */
function serveWorld({ indicators = [indicator(C2)], runs = [], entityStatus = 200 }: World = {}) {
  server.use(
    http.get(apiUrl(`/tickets/${INCIDENT.id}/context`), () =>
      HttpResponse.json([
        {
          kind: "network",
          status: "ok",
          source: "fortigate",
          data: { indicatorTraffic: [{ dstIp: "203.0.113.47", bytes: 4096 }] },
        },
      ]),
    ),
    http.get(apiUrl(`/tickets/${INCIDENT.id}/activity`), () =>
      HttpResponse.json({ items: [], nextCursor: null }),
    ),
    http.get(apiUrl("/entities/:entityId"), ({ params }) => {
      if (params.entityId !== C2_IP) {
        return HttpResponse.json(apiError("not_found", "x"), { status: 404 });
      }
      if (entityStatus !== 200) {
        return HttpResponse.json(apiError("connector_unavailable", "x"), {
          status: entityStatus,
        });
      }
      return HttpResponse.json({
        id: C2_IP,
        kind: "ip",
        displayName: "203.0.113.47",
        attributes: { "cti.cti-mock": ctiAttribute(...indicators) },
        sources: ["taxii-cti"],
      });
    }),
    http.get(apiUrl(`/tickets/${INCIDENT.id}/action-runs`), () => HttpResponse.json(runs)),
  );
}

async function openIncident(roles = ["analyst_l2"], world: World = {}) {
  serveMe(roles);
  serveTicket(INCIDENT);
  serveWorld(world);
  const rendered = await renderApp(`/tickets/${INCIDENT.id}`);
  const panel = await screen.findByRole("region", { name: "CTI sightings" });
  return { ...rendered, panel };
}

/** Typing a justification is slow on a loaded machine; the default 5 s is too tight. */
const TYPING_UNDER_LOAD_TIMEOUT_MS = 20_000;

describe("report a sighting", { timeout: TYPING_UNDER_LOAD_TIMEOUT_MS }, () => {
  it("lists the incident's indicator with its CTI facts", async () => {
    const { panel } = await openIncident();
    const list = within(panel).getByRole("list", { name: "Indicators on this incident" });
    expect(within(list).getByText("Example National CERT (fictional)")).toBeTruthy();
    expect(within(list).getAllByText("TLP:AMBER").length).toBeGreaterThan(0);
    expect(within(panel).getByText("No sighting was reported for this incident.")).toBeTruthy();
  });

  it("previews the exact JSON as text and requests the sighting bound to its hash", async () => {
    const previewCall = capture(
      "post",
      `/tickets/${INCIDENT.id}/cti-sightings/preview`,
      200,
      preview({ x_note: "<script>alert(1)</script>" }),
    );
    const requestCall = capture(
      "post",
      `/tickets/${INCIDENT.id}/cti-sightings`,
      202,
      actionRun({}),
    );
    const { user, panel } = await openIncident();
    await user.click(within(panel).getByRole("button", { name: `Report sighting of ${C2}` }));

    const group = await within(panel).findByRole("group", { name: "Preview of the sighting" });
    const json = await within(group).findByLabelText("The exact JSON that will leave the bank");
    expect(json.tagName).toBe("PRE");
    expect(JSON.parse(json.textContent ?? "")).toEqual(
      envelope({ x_note: "<script>alert(1)</script>" }),
    );
    expect(group.querySelector("script")).toBeNull();
    expect(previewCall.bodies).toEqual([{ instanceId: "cti-mock", indicatorId: C2 }]);

    const submit = within(group).getByRole("button", { name: "Request sighting" });
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    await user.type(within(group).getByLabelText("Justification"), "C2 of the stealer seen");
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    await user.click(within(group).getByRole("checkbox"));
    await user.click(submit);

    expect((await within(panel).findByRole("status")).textContent).toMatch(
      /waits for one approver who is not you/,
    );
    expect(requestCall.bodies).toEqual([
      {
        instanceId: "cti-mock",
        indicatorId: C2,
        envelopeSha256: SHA,
        justification: "C2 of the stealer seen",
        confirm: true,
      },
    ]);
  });

  it.each([
    [
      409,
      "sighting_leaks_internal_value",
      "Refused: the sighting would contain a value of an internal entity of this incident (a host name, an address of the bank, a login or a mail address).",
    ],
    [
      409,
      "indicator_not_active",
      "Refused: the indicator is no longer active (revoked or expired).",
    ],
    [409, "tlp_never_leaves", "Refused: this indicator's TLP never leaves the bank."],
    [
      503,
      "cti_unavailable",
      "The CTI platform is not available right now. Only the sighting is affected; try again later.",
    ],
  ])("explains a refused preview (%s %s) by its code", async (status, reason, text) => {
    capture(
      "post",
      `/tickets/${INCIDENT.id}/cti-sightings/preview`,
      status,
      apiError(
        status === 503 ? "connector_unavailable" : "conflict",
        "server text LAPTOP-ZH-0412",
        {
          reason,
        },
      ),
    );
    const { user, panel } = await openIncident();
    await user.click(within(panel).getByRole("button", { name: `Report sighting of ${C2}` }));
    expect((await within(panel).findByRole("alert")).textContent).toBe(text);
    expect(panel.textContent).not.toContain("server text");
  });

  it("asks for a new preview when the sighting changed since", async () => {
    capture("post", `/tickets/${INCIDENT.id}/cti-sightings/preview`, 200, preview());
    capture(
      "post",
      `/tickets/${INCIDENT.id}/cti-sightings`,
      409,
      apiError("conflict", "x", { reason: "preview_changed" }),
    );
    const { user, panel } = await openIncident();
    await user.click(within(panel).getByRole("button", { name: `Report sighting of ${C2}` }));
    const group = await within(panel).findByRole("group", { name: "Preview of the sighting" });
    await user.type(await within(group).findByLabelText("Justification"), "C2 of the stealer seen");
    await user.click(within(group).getByRole("checkbox"));
    await user.click(within(group).getByRole("button", { name: "Request sighting" }));
    expect((await within(group).findByRole("alert")).textContent).toBe(
      "The sighting changed since your preview (new evidence). Preview it again.",
    );
  });

  it("offers no report for a revoked, an expired or an AMBER+STRICT indicator", async () => {
    const { panel } = await openIncident(["analyst_l2"], {
      indicators: [
        indicator(C2, { state: "revoked", active: false }),
        indicator("indicator--6e3b1c40-9d5f-5082-8c3e-4f6a8b0c2d35", {
          validUntil: "2026-10-01T00:00:00+00:00",
        }),
        indicator("indicator--7f4c2d51-0e60-5193-9d4f-5a7b9c1d3e46", { tlp: "amber_strict" }),
      ],
    });
    expect(within(panel).queryByRole("button", { name: /Report sighting/ })).toBeNull();
    expect(within(panel).getAllByText("Not active: no sighting can be reported.")).toHaveLength(2);
    expect(within(panel).getByText("TLP:AMBER+STRICT never leaves the bank.")).toBeTruthy();
  });

  it("is read only for an auditor", async () => {
    const { panel } = await openIncident(["auditor"]);
    expect(within(panel).queryByRole("button", { name: /Report sighting/ })).toBeNull();
    expect(within(panel).getByText(/Only the incident's team can report a sighting/)).toBeTruthy();
  });
});

describe("the sightings of an incident", { timeout: 20_000 }, () => {
  const published = {
    data: {
      instanceId: "cti-mock",
      collectionId: "f2f265ab-38aa-5470-bad4-875f14209a37",
      objectIds: [SIGHTING, BANK],
      httpStatus: null,
      statusId: "2d086da7-4bdc-4f91-900e-d77486753710",
      status: "complete",
      successCount: 2,
      failureCount: 0,
      pendingCount: 0,
      servedId: SIGHTING,
      markingConfirmed: true,
      outcome: "published",
      checkedAt: "2026-10-30T08:10:00Z",
    },
  };

  async function sightingItem(runOverrides: Record<string, unknown>) {
    const { panel } = await openIncident(["analyst_l2"], { runs: [actionRun(runOverrides)] });
    const list = await within(panel).findByRole("list", { name: "Sightings" });
    const [item] = within(list).getAllByRole("listitem");
    return item as HTMLElement;
  }

  it("waiting for approval: one approver who is not the requester decides", async () => {
    const item = await sightingItem({});
    expect(within(item).getByText("Waiting for approval")).toBeTruthy();
    expect(within(item).getByText(/One approver who is not the requester/)).toBeTruthy();
    expect(within(item).getByText("Requested by rkeller")).toBeTruthy();
    expect(within(item).getByRole("link", { name: "Open approvals" })).toBeTruthy();
    expect(within(item).getByText(`Sighting of ${C2}`)).toBeTruthy();
  });

  it("published only after the read-back", async () => {
    const item = await sightingItem({
      status: "succeeded",
      approvedBy: "avogel",
      result: published,
      finishedAt: "2026-10-30T08:10:00Z",
    });
    expect(within(item).getByText("Published")).toBeTruthy();
    expect(within(item).getByText(/read the sighting back/)).toBeTruthy();
    expect(within(item).getByText(/Approved by avogel/)).toBeTruthy();
  });

  it("not confirmed after the read-back, even with a complete status", async () => {
    const item = await sightingItem({
      status: "succeeded",
      approvedBy: "avogel",
      result: {
        data: {
          ...published.data,
          servedId: null,
          markingConfirmed: false,
          outcome: "not_confirmed",
        },
      },
    });
    expect(within(item).getByText("Not confirmed")).toBeTruthy();
    expect(within(item).getByText(/do not count it as shared/)).toBeTruthy();
    expect(within(item).queryByText("Published")).toBeNull();
  });

  it.each([
    [
      "cti-sightings: sighting_leaks_internal_value",
      "Refused: the sighting would contain a value of an internal entity of this incident (a host name, an address of the bank, a login or a mail address).",
    ],
    [
      "taxii-cti-publish: testing_dry_run_only",
      "Refused: this work item is marked as testing, so nothing is sent to the product.",
    ],
    [
      "taxii-cti-publish: HTTP 503",
      "The CTI platform did not answer. The sighting was not confirmed; request it again later.",
    ],
  ])("a refused run shows its reason (%s)", async (error, text) => {
    const item = await sightingItem({ status: "failed", result: { error } });
    expect(within(item).getByText("Failed")).toBeTruthy();
    expect(within(item).getByText(text)).toBeTruthy();
    expect(item.textContent).not.toContain(error);
  });

  it("an unknown error text never reaches the page", async () => {
    const secret = "broker said LAPTOP-ZH-0412 jmeier@example-privatbank.example 192.0.2.10";
    const item = await sightingItem({ status: "failed", result: { error: secret } });
    expect(within(item).getByText("Failed")).toBeTruthy();
    expect(within(item).getByText("Nothing was confirmed as sent.")).toBeTruthy();
    expect(document.body.textContent).not.toContain("broker said");
    expect(document.body.innerHTML).not.toContain("jmeier@example-privatbank.example");
  });

  it("a rejected sighting", async () => {
    const item = await sightingItem({ status: "rejected" });
    expect(within(item).getByText("Rejected")).toBeTruthy();
  });
});

describe("a CTI outage degrades only the CTI panel (NFR-12)", { timeout: 20_000 }, () => {
  it("the incident page loads when the sightings cannot be read", async () => {
    serveMe(["analyst_l2"]);
    serveTicket(INCIDENT);
    serveWorld();
    server.use(
      http.get(apiUrl(`/tickets/${INCIDENT.id}/action-runs`), () =>
        HttpResponse.json(apiError("connector_unavailable", "x"), { status: 503 }),
      ),
    );
    await renderApp(`/tickets/${INCIDENT.id}`);
    const panel = await screen.findByRole("region", { name: "CTI sightings" });
    expect((await within(panel).findByRole("alert")).textContent).toMatch(
      /The sightings could not be loaded/,
    );
    expect(await screen.findByRole("heading", { name: INCIDENT.title, level: 1 })).toBeTruthy();
    expect(screen.getByRole("region", { name: /Activity/ })).toBeTruthy();
  });

  it("the incident page loads when the entity lookups fail", async () => {
    serveMe(["analyst_l2"]);
    serveTicket(INCIDENT);
    serveWorld({ entityStatus: 503 });
    await renderApp(`/tickets/${INCIDENT.id}`);
    expect(await screen.findByRole("heading", { name: INCIDENT.title, level: 1 })).toBeTruthy();
    expect(screen.queryByRole("region", { name: "CTI sightings" })).toBeNull();
  });

  it("a preview during an outage fails only inside the panel", async () => {
    capture(
      "post",
      `/tickets/${INCIDENT.id}/cti-sightings/preview`,
      503,
      apiError("connector_unavailable", "x", { reason: "cti_unavailable" }),
    );
    const { user, panel } = await openIncident();
    await user.click(within(panel).getByRole("button", { name: `Report sighting of ${C2}` }));
    expect((await within(panel).findByRole("alert")).textContent).toMatch(/not available/);
    expect(screen.getByRole("heading", { name: INCIDENT.title, level: 1 })).toBeTruthy();
  });
});

describe("other work items", () => {
  it("shows no sighting panel on a threat hunt", async () => {
    serveMe(["analyst_l2"]);
    serveTicket({ id: "SEC-HUN-48230", type: "threat_hunt", title: "Hunt", state: "open" });
    await renderApp("/tickets/SEC-HUN-48230");
    await screen.findByRole("heading", { name: "Hunt", level: 1 });
    expect(screen.queryByRole("region", { name: "CTI sightings" })).toBeNull();
  });
});

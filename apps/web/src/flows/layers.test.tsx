import { screen, within } from "@testing-library/react";
import { http, HttpResponse, type JsonBodyType } from "msw";
import { afterEach, describe, expect, it, vi } from "vitest";

import { capture, serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { apiUrl, requestedUrls, server } from "../shell/test/server";
import { CMDB_FLOW, FLOW_ID, serveFlows, shadowRun } from "./test/fixtures";

const main = () => screen.getByRole("main");

async function open(path: string, roles: string[], id = "admin2") {
  serveMe(roles, [], id);
  serveFlows();
  return renderApp(path, { entityDrawer: false });
}

const RUN_ID = "5d7f9b1c-3e5a-4c7e-8a9b-0d2f4b6d8f1a";

function reprocessRun(fields: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: RUN_ID,
    flowId: FLOW_ID,
    flowVersion: 1,
    windowFrom: "2026-10-27T00:00:00Z",
    windowTo: "2026-10-28T00:00:00Z",
    reasonCode: "vendor_schema_change",
    justification: "The vendor renamed the severity field; bank change CHG-48292.",
    status: "requested",
    requestedBy: "admin1",
    requestedAt: "2026-10-28T08:00:00Z",
    ...fields,
  };
}

function serveRuns(items: Record<string, unknown>[]): void {
  server.use(
    http.get(apiUrl(`/flows/${FLOW_ID}/reprocess-runs`), () =>
      HttpResponse.json({ items, nextCursor: null } as JsonBodyType),
    ),
  );
}

afterEach(() => {
  vi.useRealTimers();
});

describe("the flow page's layers", { timeout: 20_000 }, () => {
  it("shows the input and output layer and the counts per layer", async () => {
    const since = requestedUrls.length;
    await open(`/admin/flows/${FLOW_ID}`, ["platform_admin"]);
    await within(main()).findByRole("heading", { level: 1, name: /Defender XDR/ });
    expect(within(main()).getByText("Silver · normalise")).toBeTruthy();
    expect(within(main()).getByText("Bronze → Silver")).toBeTruthy();
    const counts = within(main()).getByRole("region", { name: "Counts per layer" });
    const steps = await within(counts).findByRole("list", { name: "From Bronze to Gold" });
    expect(
      within(steps)
        .getAllByRole("heading", { level: 3 })
        .map((h) => h.textContent),
    ).toEqual(["Bronze", "Silver", "Gold"]);
    expect(steps.querySelector('[data-layer="bronze"]')?.textContent).toBe("Bronze12,400 items");
    expect(steps.querySelector('[data-layer="silver"]')?.textContent).toBe(
      "Silver11,950 signals, 430 ignored, 20 rejected",
    );
    expect(await within(counts).findByText("3 work items opened, 41 joined")).toBeTruthy();
    expect(counts.textContent).toContain("Bronze and Silver: the last 24 hours.");
    const stats = requestedUrls.slice(since).find((url) => url.includes("/layers/bronze/stats"));
    const params = new URL(stats ?? "http://x").searchParams;
    expect(params.get("sourceId")).toBe("defender-xdr");
    expect(Date.parse(params.get("to") ?? "") - Date.parse(params.get("from") ?? "")).toBe(
      86_400_000,
    );
  });

  it("a Gold flow reads Silver and has no source counts and no reprocessing", async () => {
    serveMe(["platform_admin"], [], "admin2");
    serveFlows({ flow: { ...CMDB_FLOW } });
    const since = requestedUrls.length;
    await renderApp(`/admin/flows/${String(CMDB_FLOW.id)}`, { entityDrawer: false });
    await within(main()).findByRole("heading", { level: 1, name: /CMDB/ });
    expect(within(main()).getByText("Silver → Gold")).toBeTruthy();
    expect(within(main()).getByText(/only a source's Silver flow shows them/)).toBeTruthy();
    expect(
      within(main()).queryByRole("region", { name: "Reprocessing rejected items" }),
    ).toBeNull();
    expect(requestedUrls.slice(since).some((url) => url.includes("reprocess-runs"))).toBe(false);
  });
});

describe("reprocess rejected items (four-eyes)", { timeout: 20_000 }, () => {
  it("a platform admin requests it with a window, a reason and a valid justification", async () => {
    serveRuns([]);
    const request = capture("post", `/flows/${FLOW_ID}/reprocess-runs`, 201, reprocessRun());
    const { user } = await open(`/admin/flows/${FLOW_ID}`, ["platform_admin"], "admin1");
    const section = await within(main()).findByRole("region", {
      name: "Reprocessing rejected items",
    });
    expect(
      await within(section).findByText("No reprocessing was requested for this flow."),
    ).toBeTruthy();
    await user.click(within(section).getByRole("button", { name: "Reprocess rejected items" }));
    const dialog = screen.getByRole("dialog", { name: /Reprocess rejected items of Defender XDR/ });
    expect(dialog.textContent).toContain("PROD version 1");
    const submit = within(dialog).getByRole("button", { name: "Request reprocessing" });
    expect((submit as HTMLButtonElement).disabled).toBe(true);

    const justification = within(dialog).getByLabelText("Justification (required)");
    await user.type(justification, "Vendor renamed it");
    expect(within(dialog).getByText("Write at least 20 characters.")).toBeTruthy();
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    await user.clear(justification);
    await user.type(justification, "Vendor renamed the field{Enter}bank change CHG-48292");
    expect(
      within(dialog).getByText(/no line breaks, tabs or other control characters/),
    ).toBeTruthy();
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    await user.clear(justification);
    await user.type(
      justification,
      "  The vendor renamed the severity field; bank change CHG-48292.  ",
    );
    await user.selectOptions(within(dialog).getByLabelText("Reason"), "flow_defect");
    await user.type(within(dialog).getByLabelText("Note (optional)"), "v4 reads both names");

    const from = within(dialog).getByLabelText("From") as HTMLInputElement;
    const to = within(dialog).getByLabelText("To") as HTMLInputElement;
    const start = from.value;
    await user.clear(from);
    await user.type(from, to.value);
    expect(within(dialog).getByText("The window must end after it starts.")).toBeTruthy();
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    await user.clear(from);
    await user.type(from, start);
    expect((submit as HTMLButtonElement).disabled).toBe(false);

    await user.click(submit);
    expect(await within(main()).findByText(/Reprocessing requested/)).toBeTruthy();
    expect(request.bodies).toHaveLength(1);
    const body = request.bodies[0] as Record<string, unknown>;
    expect(body).toMatchObject({
      reasonCode: "flow_defect",
      justification: "The vendor renamed the severity field; bank change CHG-48292.",
      flowVersion: 1,
      note: "v4 reads both names",
    });
    const window = body["window"] as { from: string; to: string };
    expect(Date.parse(window.to) - Date.parse(window.from)).toBe(86_400_000);
  });

  it("explains a refusal of the API from its reason", async () => {
    serveRuns([]);
    capture("post", `/flows/${FLOW_ID}/reprocess-runs`, 409, {
      code: "conflict",
      message: "internal",
      details: { reason: "prod_not_newer" },
    });
    const { user } = await open(`/admin/flows/${FLOW_ID}`, ["platform_admin"], "admin1");
    const section = await within(main()).findByRole("region", {
      name: "Reprocessing rejected items",
    });
    await user.click(within(section).getByRole("button", { name: "Reprocess rejected items" }));
    const dialog = screen.getByRole("dialog");
    await user.type(
      within(dialog).getByLabelText("Justification (required)"),
      "The vendor renamed the severity field; CHG-48292.",
    );
    await user.click(within(dialog).getByRole("button", { name: "Request reprocessing" }));
    expect((await within(dialog).findByRole("alert")).textContent).toMatch(
      /No PROD version newer than the one that rejected these items/,
    );
  });

  it("a SOC lead who did not request it approves, naming the requested PROD version", async () => {
    serveRuns([reprocessRun()]);
    const approve = capture(
      "post",
      `/reprocess-runs/${RUN_ID}/approve`,
      200,
      reprocessRun({
        status: "approved",
        decidedBy: "kzimmermann",
        decidedAt: "2026-10-28T09:00:00Z",
      }),
    );
    const { user } = await open(`/admin/flows/${FLOW_ID}`, ["soc_lead"], "kzimmermann");
    const section = await within(main()).findByRole("region", {
      name: "Reprocessing rejected items",
    });
    expect(within(section).queryByRole("button", { name: "Reprocess rejected items" })).toBeNull();
    const table = await within(section).findByRole("table", { name: /Reprocess requests/ });
    expect(table.textContent).toContain("Waiting for a SOC lead");
    expect(table.textContent).toContain("bank change CHG-48292");
    await user.click(
      within(table).getByRole("button", { name: "Approve the reprocess request of admin1" }),
    );
    const dialog = screen.getByRole("dialog", { name: /Approve reprocessing/ });
    expect(dialog.textContent).toContain("bank change CHG-48292");
    await user.type(within(dialog).getByLabelText("Note (optional)"), "Fix confirmed in PROD.");
    await user.click(within(dialog).getByRole("button", { name: "Approve" }));
    expect(await within(section).findByText("Approved. Reprocessing starts.")).toBeTruthy();
    expect(approve.bodies).toEqual([{ flowVersion: 1, note: "Fix confirmed in PROD." }]);
  });

  it("a SOC lead rejects; a stale request and the lead's own request cannot be decided", async () => {
    const reject = capture(
      "post",
      `/reprocess-runs/${RUN_ID}/reject`,
      200,
      reprocessRun({ status: "rejected", decidedBy: "pfrei", decidedAt: "2026-10-28T09:00:00Z" }),
    );
    serveRuns([
      reprocessRun(),
      reprocessRun({ id: "6e8a0c2d-4f6b-4d8f-9a0c-2e4f6a8c0e2b", requestedBy: "pfrei" }),
      reprocessRun({ id: "7f9b1d3e-5a7c-4e9a-8b1d-3f5a7c9e1b3d", flowVersion: 9 }),
    ]);
    const { user } = await open(`/admin/flows/${FLOW_ID}`, ["soc_lead"], "pfrei");
    const table = await within(main()).findByRole("table", { name: /Reprocess requests/ });
    expect(within(table).getByText("You requested this; another SOC lead decides.")).toBeTruthy();
    expect(within(table).getByText(/PROD changed since the request/)).toBeTruthy();
    expect(within(table).getAllByRole("button", { name: /^Approve/ })).toHaveLength(1);
    await user.click(within(table).getByRole("button", { name: /^Reject/ }));
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Reject" }));
    expect(await within(main()).findByText("Rejected.")).toBeTruthy();
    expect(reject.bodies).toEqual([{ flowVersion: 1 }]);
  });

  it("a platform admin reads the runs but never decides them", async () => {
    serveRuns([
      reprocessRun({
        status: "finished",
        decidedBy: "kzimmermann",
        decidedAt: "2026-10-28T09:00:00Z",
        startedAt: "2026-10-28T09:00:00Z",
        endedAt: "2026-10-28T10:00:00Z",
        itemsSelected: 2000,
        signalsStored: 1990,
        duplicates: 4,
        rejectedAgain: 6,
        batches: 1,
      }),
      reprocessRun({ id: "6e8a0c2d-4f6b-4d8f-9a0c-2e4f6a8c0e2b" }),
    ]);
    await open(`/admin/flows/${FLOW_ID}`, ["platform_admin"], "admin2");
    const table = await within(main()).findByRole("table", { name: /Reprocess requests/ });
    expect(table.textContent).toContain(
      "2,000 selected: 1,990 stored, 4 duplicates, 6 rejected again, in 1 batches",
    );
    expect(within(table).queryByRole("button")).toBeNull();
    expect(within(table).getByText("A SOC lead decides.")).toBeTruthy();
  });
});

describe("the recorded window of a shadow run", { timeout: 20_000 }, () => {
  it("starts a shadow run on recorded batches within the last 7 days", async () => {
    const start = capture(
      "post",
      `/flows/${FLOW_ID}/versions/2/shadow-runs`,
      202,
      shadowRun({
        status: "running",
        endedAt: null,
        batches: 0,
        same: 0,
        changed: 0,
        changedFields: [],
        recorded: true,
        windowFrom: "2026-10-26T08:05:00Z",
        windowTo: "2026-10-27T08:05:00Z",
      }) as JsonBodyType,
    );
    const { user } = await open(`/admin/flows/${FLOW_ID}/versions/2`, ["platform_admin"]);
    const shadow = await within(main()).findByRole("region", { name: "Shadow runs against PROD" });
    await user.click(
      within(shadow).getByRole("button", { name: "Shadow run on recorded batches" }),
    );
    const dialog = screen.getByRole("dialog", { name: /on recorded batches/ });
    const from = within(dialog).getByLabelText("From") as HTMLInputElement;
    const to = within(dialog).getByLabelText("To") as HTMLInputElement;
    const submit = within(dialog).getByRole("button", { name: "Start the shadow run" });
    expect((submit as HTMLButtonElement).disabled).toBe(false);

    const eightDays = new Date(Date.now() - 8 * 86_400_000);
    const pad = (n: number) => String(n).padStart(2, "0");
    const local = `${String(eightDays.getFullYear())}-${pad(eightDays.getMonth() + 1)}-${pad(
      eightDays.getDate(),
    )}T${pad(eightDays.getHours())}:${pad(eightDays.getMinutes())}`;
    const original = from.value;
    await user.clear(from);
    await user.type(from, local);
    expect(within(dialog).getByText(/cannot start more than 7 days ago/)).toBeTruthy();
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    await user.clear(from);
    await user.type(from, original);

    const batches = within(dialog).getByLabelText("Batches (at most 50)");
    await user.clear(batches);
    await user.type(batches, "51");
    expect(within(dialog).getByText("Enter a number from 1 to 50.")).toBeTruthy();
    await user.clear(batches);
    await user.type(batches, "5");
    expect(to.value).not.toBe("");
    await user.click(submit);
    await vi.waitFor(() => expect(start.bodies).toHaveLength(1));
    const body = start.bodies[0] as {
      commitSha: string;
      batches: number;
      recorded: { from: string; to: string };
    };
    expect(body.commitSha).toBe("a94a8fe5ccb19ba61c4c0873d391e987982fbbd3");
    expect(body.batches).toBe(5);
    expect(Date.parse(body.recorded.to) - Date.parse(body.recorded.from)).toBe(86_400_000);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("marks a recorded run with its window, and explains not_recorded", async () => {
    serveMe(["platform_admin"], [], "admin2");
    serveFlows({
      shadowRuns: [
        shadowRun({
          recorded: true,
          windowFrom: "2026-10-26T08:05:00Z",
          windowTo: "2026-10-27T08:05:00Z",
        }),
      ],
    });
    capture("post", `/flows/${FLOW_ID}/versions/2/shadow-runs`, 409, {
      code: "conflict",
      message: "x",
      details: { reason: "not_recorded" },
    });
    const { user } = await renderApp(`/admin/flows/${FLOW_ID}/versions/2`, { entityDrawer: false });
    const shadow = await within(main()).findByRole("region", { name: "Shadow runs against PROD" });
    const table = await within(shadow).findByRole("table");
    expect(table.textContent).toContain("Recorded:");
    await user.click(
      within(shadow).getByRole("button", { name: "Shadow run on recorded batches" }),
    );
    const dialog = screen.getByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Start the shadow run" }));
    expect((await within(dialog).findByRole("alert")).textContent).toContain(
      "Bronze does not record this flow's source",
    );
  });

  it("is not offered to a SOC lead", async () => {
    await open(`/admin/flows/${FLOW_ID}/versions/2`, ["soc_lead"], "kzimmermann");
    const shadow = await within(main()).findByRole("region", { name: "Shadow runs against PROD" });
    expect(within(shadow).queryByRole("button", { name: /recorded batches/ })).toBeNull();
  });
});

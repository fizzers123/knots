import { screen, within } from "@testing-library/react";
import { http, HttpResponse, type JsonBodyType } from "msw";
import { describe, expect, it } from "vitest";

import { apiError, serveMe } from "../findings/test/helpers";
import { apiUrl, requestedUrls, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";

/**
 * The connector page of taxii-cti (AN-036): collections with their direction and the last
 * read's counts, "No run recorded yet" while the worker records none, a read that failed
 * part-way with its code and what it counted before (AN-050), the instance's state, and
 * deny by default for roles without `connector.read`.
 */
const READ = "ebc76be2-9180-5b2d-810d-269de39a3b17";
const PUBLISH = "f2f265ab-38aa-5470-bad4-875f14209a37";

function instance(overrides: Record<string, unknown> = {}) {
  return {
    instanceId: "cti-mock",
    connectorId: "taxii-cti",
    enabled: true,
    stopped: false,
    publishWriter: true,
    collections: [
      { collectionId: READ, directions: ["read"], advisories: true, lastRun: null },
      { collectionId: PUBLISH, directions: ["publish"], advisories: false, lastRun: null },
    ],
    ...overrides,
  };
}

function serveInstances(body: JsonBodyType, status = 200) {
  server.use(http.get(apiUrl("/cti/instances"), () => HttpResponse.json(body, { status })));
}

function collections() {
  return screen.getByRole("table", { name: "Collections of cti-mock" });
}

function rows() {
  const table = collections();
  return within(table)
    .getAllByRole("row")
    .slice(1)
    .map((row) =>
      [...within(row).getAllByRole("rowheader"), ...within(row).getAllByRole("cell")].map(
        (cell) => cell.textContent,
      ),
    );
}

describe("the CTI sources page", () => {
  it("shows the collections with direction and no run recorded yet", async () => {
    serveMe(["soc_lead"]);
    serveInstances([instance()]);
    await renderApp("/cti/instances");
    expect(await screen.findByRole("heading", { name: "Instance cti-mock" })).toBeTruthy();
    expect(screen.getByText("Running")).toBeTruthy();
    expect(screen.getByText("Configured")).toBeTruthy();
    expect(rows()).toEqual([
      [READ, "ReadReports become advisories", "No run recorded yet"],
      [PUBLISH, "Publish", "Not read"],
    ]);
  });

  it("shows the last read's counts with the refusals per reason", async () => {
    serveMe(["auditor"]);
    serveInstances([
      instance({
        collections: [
          {
            collectionId: READ,
            directions: ["read", "publish"],
            advisories: false,
            lastRun: {
              finishedAt: "2026-10-30T08:00:00Z",
              read: 14,
              accepted: 9,
              context: 2,
              refused: { tlp_red_refused: 1, not_read: 2 },
            },
          },
        ],
      }),
    ]);
    await renderApp("/cti/instances");
    await screen.findByRole("heading", { name: "Instance cti-mock" });
    const [row] = rows();
    expect(row?.[1]).toBe("Read, Publish");
    expect(row?.[2]).toMatch(/14 read, 9 accepted, 2 context/);
    expect(row?.[2]).toMatch(/Refused: Type not read: 2, TLP:RED: 1/);
    expect(row?.[2]).not.toMatch(/Failed/);
    expect(within(collections()).queryByRole("status")).toBeNull();
  });

  it("shows a full read that accounts for every object, the seal's refusals included", async () => {
    serveMe(["soc_lead"]);
    serveInstances([
      instance({
        collections: [
          {
            collectionId: READ,
            directions: ["read"],
            advisories: true,
            lastRun: {
              finishedAt: "2026-11-21T07:05:00Z",
              read: 5,
              accepted: 3,
              context: 1,
              refused: { oversize: 1 },
              failed: null,
            },
          },
        ],
      }),
    ]);
    await renderApp("/cti/instances");
    await screen.findByRole("heading", { name: "Instance cti-mock" });
    const [row] = rows();
    expect(row?.[2]).toMatch(/5 read, 3 accepted, 1 context/);
    expect(row?.[2]).toMatch(/Refused: Too large to keep: 1/);
    expect(row?.[2]).not.toMatch(/Failed/);
  });

  it("shows a read that failed part-way with its code and what it counted before", async () => {
    serveMe(["auditor"]);
    serveInstances([
      instance({
        collections: [
          {
            collectionId: READ,
            directions: ["read"],
            advisories: true,
            lastRun: {
              finishedAt: "2026-11-21T07:10:00Z",
              read: 20,
              accepted: 6,
              context: 2,
              refused: { schema: 1 },
              failed: "silver_timed_out",
            },
          },
        ],
      }),
    ]);
    await renderApp("/cti/instances");
    await screen.findByRole("heading", { name: "Instance cti-mock" });
    const status = within(collections()).getByRole("status");
    expect(status.textContent).toMatch(/Failed/);
    expect(status.textContent).toMatch(/Processing the objects took too long \(silver_timed_out\)/);
    expect(status.textContent).toMatch(/Counted before the read failed/);
    const [row] = rows();
    expect(row?.[2]).toMatch(/20 read, 6 accepted, 2 context/);
    expect(row?.[2]).toMatch(/Refused: Not valid STIX: 1/);
  });

  it("a failed read's code from the server's side shows the generic text and the code", async () => {
    serveMe(["platform_admin"]);
    serveInstances([
      instance({
        collections: [
          {
            collectionId: READ,
            directions: ["read"],
            advisories: true,
            lastRun: {
              finishedAt: "2026-11-21T07:15:00Z",
              read: 0,
              accepted: 0,
              context: 0,
              refused: {},
              failed: "envelope_invalid",
            },
          },
        ],
      }),
    ]);
    await renderApp("/cti/instances");
    await screen.findByRole("heading", { name: "Instance cti-mock" });
    expect(within(collections()).getByRole("status").textContent).toMatch(
      /The read from the server failed \(envelope_invalid\)/,
    );
    expect(rows()[0]?.[2]).toMatch(/0 read, 0 accepted, 0 context/);
  });

  it("shows a stopped instance and a missing writer", async () => {
    serveMe(["platform_admin"]);
    serveInstances([instance({ enabled: false, stopped: true, publishWriter: false })]);
    await renderApp("/cti/instances");
    expect(await screen.findByText("Stopped (emergency stop)")).toBeTruthy();
    expect(screen.getByText("Not configured: no sighting can be sent")).toBeTruthy();
  });

  it("says when no CTI source is configured", async () => {
    serveMe(["soc_lead"]);
    serveInstances([]);
    await renderApp("/cti/instances");
    expect(await screen.findByText(/No CTI source is configured/)).toBeTruthy();
  });

  it("an error stays on the page with a retry", async () => {
    serveMe(["soc_lead"]);
    serveInstances(apiError("internal", "x"), 500);
    await renderApp("/cti/instances");
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/could not be loaded/);
    expect(within(alert).getByRole("button", { name: "Try again" })).toBeTruthy();
  });

  it.each(["analyst_l1", "analyst_l2", "incident_responder", "approver", "employee"])(
    "%s gets an explanation and no request is made",
    async (role) => {
      serveMe([role]);
      const before = requestedUrls.length;
      await renderApp("/cti/instances");
      expect((await screen.findByRole("alert")).textContent).toMatch(
        /Only platform admins, SOC leads and auditors/,
      );
      expect(requestedUrls.slice(before).some((url) => url.includes("/cti/instances"))).toBe(false);
    },
  );
});

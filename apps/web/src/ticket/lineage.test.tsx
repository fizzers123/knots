import { operations } from "@vibesoar/contracts-ts";
import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse, type JsonBodyType } from "msw";
import { describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { apiUrl, requestedUrls, server } from "../shell/test/server";
import { serveTicketStory, ticket, TICKET_ID } from "./test/fixtures";

/**
 * The Lineage panel and the raw view on SEC-INC-48213 against MSW (LY-021, ADR 0019
 * sections 3.3 and 4): loaded on demand; signals with their Bronze state, connector and
 * Silver flow versions, the late mark; alerts, decisions with input refs, context
 * sections; the "Raw item" button only for analyst_l2 and incident_responder where the API
 * allows it (never for analyst_l1, auditors or platform admins); the raw view as
 * preformatted text with masked fields marked; one request per open, nothing cached.
 */
const LINEAGE = operations["getTicketLineage"]?.response as {
  signals: Record<string, unknown>[];
};
const RAW = operations["getSignalRaw"]?.response as Record<string, unknown>;
const SIGNAL = "3f8a1c5e-7b2d-5e4f-9a1c-3e5f7a9b1c2d";

function serveLineage(lineage: unknown = LINEAGE): void {
  server.use(
    http.get(apiUrl(`/tickets/${TICKET_ID}/lineage`), () =>
      HttpResponse.json(lineage as JsonBodyType),
    ),
  );
}

async function openLineage(roles: string[], id = "rkeller") {
  serveMe(roles, ["soc-l2"], id);
  serveTicketStory();
  const rendered = await renderApp(`/tickets/${TICKET_ID}`, { entityDrawer: false });
  await screen.findByRole("heading", { level: 1, name: ticket.title });
  const panel = await screen.findByRole("region", { name: "Lineage" });
  return { ...rendered, panel };
}

async function show(user: { click: (el: Element) => Promise<void> }, panel: HTMLElement) {
  await user.click(within(panel).getByRole("button", { name: "Show lineage" }));
  return within(panel).findByRole("table", { name: /Signals and the Bronze items/ });
}

function lineageRequests(since: number): string[] {
  return requestedUrls.slice(since).filter((url) => url.endsWith("/lineage"));
}

function rawRequests(since: number): string[] {
  return requestedUrls.slice(since).filter((url) => url.endsWith("/raw"));
}

describe("the Lineage panel", { timeout: 20_000 }, () => {
  it("loads on demand and shows signals, alerts, decisions (entity refs open the drawer, a connector ref stays text) and context", async () => {
    serveLineage();
    const since = requestedUrls.length;
    const { user, panel } = await openLineage(["incident_responder"]);
    expect(lineageRequests(since)).toEqual([]);
    const signals = await show(user, panel);
    expect(lineageRequests(since)).toHaveLength(1);

    const recorded = signals.querySelector(`[data-signal="${SIGNAL}"]`) as HTMLElement;
    expect(recorded.textContent).toContain("defender-xdr");
    expect(recorded.textContent).toMatch(/Sealed until/);
    expect(recorded.textContent).toContain("v2 · alerts");
    expect(recorded.textContent).toContain("defender-xdr-normalise v1");
    expect(recorded.textContent).not.toContain("Late");
    const history = signals.querySelector('[data-signal="9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"]');
    expect(history?.textContent).toContain("Not recorded");
    expect(history?.textContent).toContain("Built in");

    const alerts = within(panel).getByRole("table", { name: /Alerts and their Bronze items/ });
    expect(alerts.textContent).toContain("defender-endpoint:da637f0c1e2b");
    const decisions = within(panel).getByRole("table", { name: /Decisions on this work item/ });
    expect(decisions.textContent).toContain("User risk score");
    expect(decisions.textContent).toContain("simple-ueba v3");
    expect(within(decisions).getByRole("link", { name: "device:LAPTOP-ZH-0412" })).toBeTruthy();
    expect(within(decisions).queryByRole("link", { name: "connector:entra-id@2" })).toBeNull();
    expect(within(decisions).getByText("connector:entra-id@2")).toBeTruthy();
    const context = within(panel).getByRole("table", { name: /Context sections/ });
    expect(context.textContent).toMatch(/Endpoint.*Complete.*defender-endpoint · v2/);
    await user.click(within(panel).getByRole("button", { name: "Hide lineage" }));
    expect(within(panel).queryByRole("table")).toBeNull();
  });

  it("marks signals stored by reprocessing as late", async () => {
    const [first, ...rest] = LINEAGE.signals;
    serveLineage({ ...LINEAGE, signals: [{ ...first, reprocessed: true }, ...rest] });
    const { user, panel } = await openLineage(["analyst_l2"]);
    const signals = await show(user, panel);
    const late = within(signals).getByText("Late");
    expect(late.getAttribute("title")).toMatch(/reprocessing/);
  });

  it("explains a lineage the caller may not read", async () => {
    server.use(
      http.get(apiUrl(`/tickets/${TICKET_ID}/lineage`), () =>
        HttpResponse.json({ code: "not_found", message: "x" }, { status: 404 }),
      ),
    );
    const { user, panel } = await openLineage(["analyst_l1"], "avogel");
    await user.click(within(panel).getByRole("button", { name: "Show lineage" }));
    expect(
      await within(panel).findByText("The lineage of this work item is not available to you."),
    ).toBeTruthy();
  });

  it("refuses an answer that breaks the contract", async () => {
    serveLineage({ ...LINEAGE, signals: [{ ...LINEAGE.signals[0], signalId: "not-a-uuid" }] });
    const { user, panel } = await openLineage(["analyst_l2"]);
    await user.click(within(panel).getByRole("button", { name: "Show lineage" }));
    expect(await within(panel).findByText("The lineage could not be loaded.")).toBeTruthy();
    expect(within(panel).queryByRole("table")).toBeNull();
  });

  it("is not shown to a platform admin, who reads no business data", async () => {
    serveMe(["platform_admin"], [], "admin1");
    serveTicketStory();
    await renderApp(`/tickets/${TICKET_ID}`, { entityDrawer: false });
    await screen.findByRole("heading", { level: 1, name: ticket.title });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByRole("region", { name: "Lineage" })).toBeNull();
  });
});

describe("the raw button", { timeout: 20_000 }, () => {
  it.each([["analyst_l2"], ["incident_responder"]])(
    "%s gets it where the API allows",
    async (role) => {
      serveLineage();
      const { user, panel } = await openLineage([role]);
      const signals = await show(user, panel);
      expect(within(signals).getAllByRole("button", { name: /Open the raw item/ })).toHaveLength(1);
    },
  );

  it("analyst_l1 sees the Lineage panel without the raw button, even if an answer said otherwise (L7)", async () => {
    serveLineage();
    const { user, panel } = await openLineage(["analyst_l1"], "avogel");
    const signals = await show(user, panel);
    expect(signals.textContent).toContain("defender-xdr");
    expect(within(panel).queryByRole("button", { name: /raw item/i })).toBeNull();
  });

  it("the auditor sees the lineage without the raw button and without any control", async () => {
    serveLineage();
    const { user, panel } = await openLineage(["auditor"], "auditor1");
    await show(user, panel);
    expect(within(panel).queryByRole("button", { name: /raw item/i })).toBeNull();
    const windowOwnControl = /^(Collapse|Expand|Open|Restore) Lineage( over the page)?$/;
    const buttons = within(panel)
      .getAllByRole("button")
      .filter((button) => !windowOwnControl.test(button.getAttribute("aria-label") ?? ""))
      .map((button) => button.textContent);
    expect(buttons).toEqual(["Hide lineage"]);
  });

  it("is never shown for an item the API marks not viewable", async () => {
    serveLineage({
      ...LINEAGE,
      signals: LINEAGE.signals.map((signal) => ({ ...signal, rawViewable: false })),
    });
    const { user, panel } = await openLineage(["incident_responder"]);
    await show(user, panel);
    expect(within(panel).queryByRole("button", { name: /Open the raw item/ })).toBeNull();
  });
});

describe("the raw view", { timeout: 20_000 }, () => {
  it("shows the item as preformatted text with masked fields marked; asks again each time, a second audited read with nothing kept in the cache", async () => {
    serveLineage();
    const since = requestedUrls.length;
    const { user, panel } = await openLineage(["incident_responder"]);
    const signals = await show(user, panel);
    const open = within(signals).getByRole("button", {
      name: "Open the raw item of signal 3f8a1c5e",
    });
    await user.click(open);
    const dialog = await screen.findByRole("dialog", { name: "Raw item" });
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    const pre = await within(dialog).findByLabelText("Raw payload");
    expect(pre.tagName).toBe("PRE");
    const masked = [...pre.querySelectorAll('[data-masked="true"]')].map(
      (line) => line.textContent,
    );
    expect(masked).toEqual(['"upn": "[masked]" (masked)']);
    expect(pre.textContent).toContain('"deviceName": "LAPTOP-ZH-0412"');
    expect(dialog.textContent).toContain("1 field masked: user.upn");
    expect(dialog.textContent).toContain("da637f0c1e2b");
    expect(dialog.textContent).toContain("device:LAPTOP-ZH-0412, ip:203.0.113.47");
    expect(dialog.textContent).toContain("recorded in the audit trail");
    expect(dialog.textContent).toMatch(/b{64} \(checked\)/);
    expect(rawRequests(since)).toEqual([apiUrl(`/signals/${SIGNAL}/raw`)]);

    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(open);
    await user.click(open);
    await within(await screen.findByRole("dialog")).findByLabelText("Raw payload");
    expect(rawRequests(since)).toHaveLength(2);
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("says when the payload was dropped by the budget", async () => {
    serveLineage();
    const meta = RAW["meta"] as Record<string, unknown>;
    server.use(
      http.get(apiUrl(`/signals/${SIGNAL}/raw`), () =>
        HttpResponse.json({
          ...RAW,
          meta: { ...meta, payloadDropped: "budget" },
          payload: null,
          maskedFields: [],
        } as JsonBodyType),
      ),
    );
    const { user, panel } = await openLineage(["analyst_l2"]);
    const signals = await show(user, panel);
    await user.click(within(signals).getByRole("button", { name: /Open the raw item/ }));
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByText(/The payload was not kept/)).toBeTruthy();
    expect(within(dialog).queryByLabelText("Raw payload")).toBeNull();
  });

  it("shows nothing of an item that failed its integrity check, and never retries", async () => {
    serveLineage();
    let calls = 0;
    server.use(
      http.get(apiUrl(`/signals/${SIGNAL}/raw`), () => {
        calls += 1;
        return HttpResponse.json(
          { code: "conflict", message: "hash 1234", details: { reason: "bronze_integrity" } },
          { status: 409 },
        );
      }),
    );
    const { user, panel } = await openLineage(["analyst_l2"]);
    const signals = await show(user, panel);
    await user.click(within(signals).getByRole("button", { name: /Open the raw item/ }));
    const alert = await within(await screen.findByRole("dialog")).findByRole("alert");
    expect(alert.textContent).toBe(
      "The raw item failed its integrity check and is not shown. The failure is in the audit trail.",
    );
    await new Promise((resolve) => setTimeout(resolve, 50));
    await waitFor(() => expect(calls).toBe(1));
  });
});

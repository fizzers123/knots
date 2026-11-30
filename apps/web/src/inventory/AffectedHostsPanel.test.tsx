import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { appCatalogs, createTranslator } from "../i18n";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { hostState, inventoryIdOf, lastSyncOf, syncAge } from "./format";
import {
  fileServer,
  INCIDENT_ID,
  laptop,
  RULE_88_TICKET_ID,
  serveRule88Ticket,
  serveTicketServices,
  staleHosts,
  ticketServices,
} from "./test/fixtures";

const HOUR = 3_600_000;

/** Opens a work item with its "Affected hosts" panel (KN-022 acceptance) from MSW. */
async function openPanel(ticketId: string) {
  const rendered = await renderApp(`/tickets/${ticketId}`);
  const panel = await screen.findByRole("region", { name: "Affected hosts" });
  return { ...rendered, panel };
}

async function expectHeaderContextTabsAndActivityFeed(): Promise<void> {
  expect(screen.getByRole("heading", { level: 1 })).toBeTruthy();
  expect(document.getElementById("ticket-context-heading")).toBeTruthy();
  expect(await screen.findByRole("heading", { level: 2, name: "Activity" })).toBeTruthy();
}

function hostItem(panel: HTMLElement, hostName: string): HTMLElement {
  const link = within(panel).getByRole("link", { name: hostName });
  return link.closest("li") as HTMLElement;
}

function fact(item: HTMLElement, term: string): HTMLElement {
  return within(item).getByText(term, { selector: "dt" }).nextElementSibling as HTMLElement;
}

function href(link: HTMLElement): string {
  return decodeURIComponent(link.getAttribute("href") ?? "");
}

describe("affected hosts on a work item", () => {
  it("shows LAPTOP-ZH-0412 with its service, PROD instance and owner on SEC-INC-48213", async () => {
    serveTicketServices(ticketServices(INCIDENT_ID, [laptop]));
    const { panel } = await openPanel(INCIDENT_ID);
    await within(panel).findByRole("link", { name: "LAPTOP-ZH-0412" });

    const item = hostItem(panel, "LAPTOP-ZH-0412");
    expect(within(item).getByRole("img", { name: "Environment PROD" }).textContent).toBe("PROD");
    expect(fact(item, "Service instance").textContent).toBe("AT-1043 Client Workplace PROD");
    const service = fact(item, "Service");
    expect(within(service).getByRole("link").textContent).toBe("AA-1042 Client Workplace");
    expect(within(service).getByRole("img", { name: "Criticality Tier 2" })).toBeTruthy();

    const owner = within(fact(item, "Service owner")).getByRole("link", { name: "Nadia Ammann" });
    expect(href(owner)).toBe(`/tickets/${INCIDENT_ID}?entity=user:nammann`);
    expect(href(within(item).getByRole("link", { name: "LAPTOP-ZH-0412" }))).toBe(
      `/tickets/${INCIDENT_ID}?entity=device:laptop-zh-0412`,
    );
    expect(href(within(service).getByRole("link"))).toContain("?entity=service:aa-1042");
    expect(within(panel).getByText("1 host")).toBeTruthy();
    expect(within(panel).queryByRole("note")).toBeNull();
  });

  it("opens the service owner in the drawer over the work item", async () => {
    serveTicketServices(ticketServices(INCIDENT_ID, [laptop]));
    const { panel, user, router } = await openPanel(INCIDENT_ID);
    await user.click(await within(panel).findByRole("link", { name: "Nadia Ammann" }));
    await waitFor(() => expect(router.state.location.search).toEqual({ entity: "user:nammann" }));
    expect(router.state.location.pathname).toBe(`/tickets/${INCIDENT_ID}`);
    const panelUnderTheDrawer = screen.getByRole("region", { name: "Affected hosts" });
    expect(panelUnderTheDrawer).toBeTruthy();
  });

  it("shows FS-ZH01 for the work item about rule #88", async () => {
    const ticket = serveRule88Ticket();
    serveTicketServices(ticketServices(RULE_88_TICKET_ID, [fileServer]));
    const { panel } = await openPanel(RULE_88_TICKET_ID);
    expect(await screen.findByRole("heading", { level: 1, name: ticket.title })).toBeTruthy();
    await within(panel).findByRole("link", { name: "FS-ZH01" });

    const item = hostItem(panel, "FS-ZH01");
    expect(within(item).getByRole("img", { name: "Environment PROD" })).toBeTruthy();
    expect(fact(item, "Service instance").textContent).toBe("AT-1108 Finance File Services PROD");
    expect(fact(item, "Service").textContent).toContain("AA-1107 Finance File Services");
    expect(within(item).getByRole("img", { name: "Criticality Tier 1" })).toBeTruthy();
    const owner = within(fact(item, "Service owner")).getByRole("link", { name: "R. Huber" });
    expect(href(owner)).toBe(`/tickets/${RULE_88_TICKET_ID}?entity=user:rhuber`);
  });

  it("shows a degraded CMDB in this panel only, with the last sync age", async () => {
    serveTicketServices(
      ticketServices(INCIDENT_ID, staleHosts([laptop, fileServer], 3 * HOUR), "degraded"),
    );
    const { panel } = await openPanel(INCIDENT_ID);

    const note = await within(panel).findByRole("note", { name: "Inventory partly unavailable" });
    expect(note.textContent).toContain("Last sync 3 hours ago");
    expect(note.textContent).toContain("The rest of the work item is not affected.");
    expect(note.querySelector("time")?.getAttribute("dateTime")).toMatch(/^\d{4}-\d{2}-\d{2}T/);

    const staleItemWithItsAge = hostItem(panel, "LAPTOP-ZH-0412");
    expect(within(staleItemWithItsAge).getByText("Last sync 3 hours ago")).toBeTruthy();
    expect(
      within(fact(staleItemWithItsAge, "Service owner")).getByRole("link", {
        name: "Nadia Ammann",
      }),
    ).toBeTruthy();

    await expectHeaderContextTabsAndActivityFeed();
    expect(screen.getAllByRole("note", { name: "Inventory partly unavailable" })).toHaveLength(1);
    const context = document.getElementById("ticket-context-heading")?.closest("section");
    expect(context?.textContent).not.toContain("Inventory");
    expect(screen.queryByText("This part could not be displayed.")).toBeNull();
  });

  it("lists hosts without their service when the inventory was never synced", async () => {
    serveTicketServices(
      ticketServices(
        INCIDENT_ID,
        [
          {
            hostEntityId: "device:laptop-zh-0412",
            hostName: "LAPTOP-ZH-0412",
            status: "unavailable",
            source: "servicenow-cmdb",
            message: "The inventory has not been synced from the CMDB yet.",
          },
        ],
        "unavailable",
      ),
    );
    const { panel } = await openPanel(INCIDENT_ID);
    const note = await within(panel).findByRole("note", { name: "Inventory unavailable" });
    expect(note.textContent).toContain("Never synced");
    const item = hostItem(panel, "LAPTOP-ZH-0412");
    expect(within(item).getByText("No inventory data")).toBeTruthy();
    expect(within(item).queryByText("Service owner")).toBeNull();
  });

  it("flags a host that is not in the inventory", async () => {
    serveTicketServices(
      ticketServices(INCIDENT_ID, [
        laptop,
        {
          hostEntityId: "device:ws-zh-9001",
          hostName: "WS-ZH-9001",
          status: "ok",
          source: "servicenow-cmdb",
          fetchedAt: laptop.fetchedAt ?? null,
          message: "Not in inventory: the CMDB does not list this host.",
        },
      ]),
    );
    const { panel } = await openPanel(INCIDENT_ID);
    await within(panel).findByRole("link", { name: "WS-ZH-9001" });
    const item = hostItem(panel, "WS-ZH-9001");
    expect(item.dataset["state"]).toBe("not_in_inventory");
    expect(within(item).getByText("Not in inventory")).toBeTruthy();
    expect(within(item).queryByRole("img", { name: /Environment/ })).toBeNull();
    expect(within(panel).getByText("2 hosts")).toBeTruthy();
    const degradedNoteForACmdbGap = within(panel).queryByRole("note");
    expect(degradedNoteForACmdbGap).toBeNull();
  });

  it("shows a failed request in the panel only, with a retry", async () => {
    server.use(
      http.get(apiUrl(`/tickets/${INCIDENT_ID}/services`), () =>
        HttpResponse.json({ code: "internal", message: "boom" }, { status: 500 }),
      ),
    );
    const { panel } = await openPanel(INCIDENT_ID);
    const alert = await within(panel).findByRole("alert");
    expect(alert.textContent).toContain("Affected hosts could not be loaded.");
    expect(within(alert).getByRole("button", { name: "Try again" })).toBeTruthy();
    expect(document.getElementById("ticket-context-heading")).toBeTruthy();
  });

  it("rejects a response that fails the contract schema", async () => {
    server.use(
      http.get(apiUrl(`/tickets/${INCIDENT_ID}/services`), () =>
        HttpResponse.json({ ticketId: INCIDENT_ID, status: "ok", hosts: [{ hostName: "X" }] }),
      ),
    );
    const { panel } = await openPanel(INCIDENT_ID);
    expect(await within(panel).findByRole("alert")).toBeTruthy();
    expect(within(panel).queryByRole("link", { name: "X" })).toBeNull();
  });

  it("says the hosts are not visible on a 404", async () => {
    server.use(
      http.get(apiUrl(`/tickets/${INCIDENT_ID}/services`), () =>
        HttpResponse.json({ code: "not_found", message: "Not found" }, { status: 404 }),
      ),
    );
    const { panel } = await openPanel(INCIDENT_ID);
    await waitFor(() =>
      expect(panel.textContent).toContain(
        "The affected hosts of this work item are not visible to you.",
      ),
    );
    expect(within(panel).queryByRole("alert")).toBeNull();
  });

  it("uses distinct styles for DEV, TEST and PROD", async () => {
    const instance = laptop.serviceInstance;
    if (instance == null) throw new Error("fixture without instance");
    const hosts = (["DEV", "TEST", "PROD"] as const).map((environment, index) => ({
      ...laptop,
      hostEntityId: `device:ws-${index}`,
      hostName: `WS-${environment}`,
      serviceInstance: { ...instance, environment },
    }));
    serveTicketServices(ticketServices(INCIDENT_ID, hosts));
    const { panel } = await openPanel(INCIDENT_ID);
    await within(panel).findByRole("link", { name: "WS-DEV" });
    const envs = ["DEV", "TEST", "PROD"].map((environment) =>
      within(panel).getByRole("img", { name: `Environment ${environment}` }),
    );
    expect(envs.map((badge) => badge.dataset["env"])).toEqual(["DEV", "TEST", "PROD"]);
    expect(envs.map((badge) => badge.textContent)).toEqual(["DEV", "TEST", "PROD"]);
  });
});

describe("affected hosts on work items without hosts", () => {
  const REQUEST_ID = "ACC-REQ-48258";

  async function openRequest(hosts: readonly (typeof laptop)[], status = 200) {
    const { ticket } = await import("../ticket/test/fixtures");
    let served = false;
    server.use(
      http.get(apiUrl(`/tickets/${REQUEST_ID}`), () =>
        HttpResponse.json({ ...ticket, id: REQUEST_ID, type: "access_request", state: "open" }),
      ),
      http.get(apiUrl(`/tickets/${REQUEST_ID}/services`), () => {
        served = true;
        return status === 200
          ? HttpResponse.json(ticketServices(REQUEST_ID, hosts))
          : HttpResponse.json({ code: "forbidden", message: "x" }, { status });
      }),
    );
    await renderApp(`/tickets/${REQUEST_ID}`);
    await screen.findByRole("heading", { level: 1 });
    await waitFor(() => expect(served).toBe(true));
  }

  it("leaves the panel out of a request without hosts", async () => {
    await openRequest([]);
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByRole("region", { name: "Affected hosts" })).toBeNull();
  });

  it("leaves it out when the caller may not read the hosts", async () => {
    await openRequest([], 403);
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByRole("region", { name: "Affected hosts" })).toBeNull();
    expect(screen.queryByText(/not visible to you/)).toBeNull();
  });

  it("shows it when the inventory names a host", async () => {
    await openRequest([fileServer]);
    expect(await screen.findByRole("region", { name: "Affected hosts" })).toBeTruthy();
  });
});

describe("inventory helpers", () => {
  const t = createTranslator(appCatalogs(), "en");

  it("formats the sync age", () => {
    const now = Date.parse("2026-10-27T12:00:00Z");
    expect(syncAge("2026-10-27T11:59:30Z", now, "en", t)).toBe("this minute");
    expect(syncAge("2026-10-27T11:15:00Z", now, "en", t)).toBe("45 minutes ago");
    expect(syncAge("2026-10-27T09:00:00Z", now, "en", t)).toBe("3 hours ago");
    expect(syncAge("2026-10-25T12:00:00Z", now, "en", t)).toBe("2 days ago");
    expect(syncAge("not a date", now, "en", t)).toBe("unknown");
  });

  it("classifies hosts like the API", () => {
    expect(hostState(laptop)).toBe("known");
    const bare = { hostEntityId: "device:x-1", hostName: "X-1" } as const;
    expect(hostState({ ...bare, status: "ok" })).toBe("not_in_inventory");
    expect(hostState({ ...bare, status: "unavailable" })).toBe("no_data");
    expect(
      hostState({ ...bare, status: "degraded", message: "Not in inventory: the CMDB ..." }),
    ).toBe("not_in_inventory");
    expect(
      hostState({ ...bare, status: "degraded", message: "Service instance AT-1 is not ..." }),
    ).toBe("instance_missing");
  });

  it("takes the oldest degraded sync", () => {
    const old = { ...laptop, status: "degraded" as const, fetchedAt: "2026-10-26T07:00:00Z" };
    const newer = { ...fileServer, status: "degraded" as const, fetchedAt: "2026-10-27T07:00:00Z" };
    expect(lastSyncOf([newer, old, fileServer])).toBe("2026-10-26T07:00:00Z");
    expect(lastSyncOf([laptop])).toBe(laptop.fetchedAt);
    expect(lastSyncOf([])).toBeUndefined();
  });

  it("reads inventory ids from entity ids", () => {
    expect(inventoryIdOf("service:aa-1042")).toBe("AA-1042");
    expect(inventoryIdOf("service_instance:at-1043")).toBe("AT-1043");
    expect(inventoryIdOf("device:fs-zh01")).toBeUndefined();
  });
});

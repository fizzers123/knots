import { act, screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { formatDateTime } from "./time";

const NOW = "2026-10-30T05:00:00Z";

const DEADLINES = [
  { ticketId: "SEC-INC-48213", regimeId: "finma", ruleId: "full", dueAt: "2026-10-30T07:42:00Z" },

  {
    ticketId: "SEC-INC-48250",
    regimeId: "finma",
    ruleId: "initial",
    dueAt: "2026-10-30T03:55:00Z",
  },
  {
    ticketId: "SEC-INC-48199",
    regimeId: "finma",
    ruleId: "initial",
    dueAt: "2026-10-29T10:00:00Z",
    metAt: "2026-10-29T09:12:00Z",
  },
];

function localHhmm(iso: string): string {
  const d = new Date(iso);
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"] });
  vi.setSystemTime(new Date(NOW));
  server.use(http.get(apiUrl("/reporting/deadlines"), () => HttpResponse.json(DEADLINES)));
});

afterEach(() => {
  vi.useRealTimers();
});

describe("reporting deadlines view", () => {
  it("is reached from the sidebar and carries the disclaimer", async () => {
    const { user } = await renderApp("/");
    const nav = screen.getByRole("navigation", { name: "Main navigation" });
    within(nav).getByRole("link", { name: "Reporting deadlines" }).focus();
    await user.keyboard("{Enter}");
    expect(
      await screen.findByRole("heading", { level: 1, name: "Reporting deadlines" }),
    ).toBeTruthy();
    expect(screen.getByText("Decision support, not legal advice")).toBeTruthy();
  });

  it("has the page header and the Reporting clocks window", async () => {
    await renderApp("/compliance/reporting");
    const main = screen.getByRole("main");
    const crumbs = within(main).getByRole("navigation", { name: "Breadcrumb" });
    expect(crumbs.textContent).toBe("ComplianceReporting deadlines");
    expect(within(crumbs).getByText("Reporting deadlines").getAttribute("aria-current")).toBe(
      "page",
    );
    const window = within(main).getByRole("region", { name: "Reporting clocks" });
    expect(
      await within(window).findByRole("table", { name: "Reporting deadlines across work items" }),
    ).toBeTruthy();
    expect(within(window).getByRole("button", { name: "Collapse Reporting clocks" })).toBeTruthy();
    expect(within(window).queryByRole("button", { name: /^Hide/ })).toBeNull();
  });

  it("shows each clock in the mono clock face with its state", async () => {
    await renderApp("/compliance/reporting");
    const table = await screen.findByRole("table", {
      name: "Reporting deadlines across work items",
    });
    const clock = (ticketId: string) => {
      const row = within(table).getByRole("row", { name: new RegExp(ticketId) });
      return row.querySelector("[data-clock]");
    };
    /** 2 h 42 min left is under 4 h: at risk, with ▲ and the words for screen readers. */
    const soon = clock("SEC-INC-48213");
    expect(soon?.getAttribute("data-clock")).toBe("at_risk");
    expect(soon?.classList.contains("mono")).toBe(true);
    expect(soon?.textContent).toBe("▲ 2 h 42 min left (due soon)");
    expect(soon?.querySelector('[aria-hidden="true"]')?.textContent).toBe("▲ ");
    expect(clock("SEC-INC-48250")?.getAttribute("data-clock")).toBe("breached");
    expect(clock("SEC-INC-48199")?.getAttribute("data-clock")).toBe("met");
  });

  it("marks a clock with 4 h or more left as running, without ▲", async () => {
    server.use(
      http.get(apiUrl("/reporting/deadlines"), () =>
        HttpResponse.json([{ ...DEADLINES[0], dueAt: "2026-10-30T09:00:00Z" }]),
      ),
    );
    await renderApp("/compliance/reporting");
    const table = await screen.findByRole("table", {
      name: "Reporting deadlines across work items",
    });
    const clock = table.querySelector("[data-clock]");
    expect(clock?.getAttribute("data-clock")).toBe("running");
    expect(clock?.textContent).toBe("4 h 0 min left");
  });

  it("lists deadlines across work items, earliest first, with regime and report names", async () => {
    await renderApp("/compliance/reporting");
    const table = await screen.findByRole("table", {
      name: "Reporting deadlines across work items",
    });
    await within(table).findAllByText("FINMA Guidance 05/2020 cyber attack report");
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows.map((row) => within(row).getAllByRole("rowheader")[0]?.textContent)).toEqual([
      "SEC-INC-48199",
      "SEC-INC-48250",
      "SEC-INC-48213",
    ]);
    const link = within(rows[2] as HTMLElement).getByRole("link", { name: "SEC-INC-48213" });
    expect(link.getAttribute("href")).toBe("/tickets/SEC-INC-48213");
    expect(within(rows[2] as HTMLElement).getByText("Full report")).toBeTruthy();
    expect(within(rows[0] as HTMLElement).getByText("Initial report")).toBeTruthy();
  });

  it("shows each due time exactly as the API minute", async () => {
    await renderApp("/compliance/reporting");
    const table = await screen.findByRole("table", {
      name: "Reporting deadlines across work items",
    });
    for (const item of DEADLINES) {
      const row = within(table).getByRole("row", { name: new RegExp(item.ticketId) });
      const times = row.querySelectorAll("time");
      const due = times[0];
      expect(due?.getAttribute("dateTime")).toBe(item.dueAt);
      expect(due?.textContent).toBe(formatDateTime(item.dueAt, "en"));
      expect(due?.textContent).toContain(localHhmm(item.dueAt));
    }
  });

  it("counts down, marks overdue and met deadlines, and ticks without reload", async () => {
    await renderApp("/compliance/reporting");
    const table = await screen.findByRole("table", {
      name: "Reporting deadlines across work items",
    });
    const open = within(table).getByRole("row", { name: /SEC-INC-48213/ });
    expect(within(open).getByTestId("countdown").textContent).toBe("2 h 42 min left");

    const late = within(table).getByRole("row", { name: /SEC-INC-48250/ });
    expect(within(late).getByTestId("countdown").textContent).toBe("Overdue by 1 h 5 min");

    const met = within(table).getByRole("row", { name: /SEC-INC-48199/ });
    expect(within(met).queryByTestId("countdown")).toBeNull();
    expect(met.textContent).toContain("Met");
    expect(met.querySelectorAll("time")[1]?.getAttribute("dateTime")).toBe("2026-10-29T09:12:00Z");

    act(() => {
      vi.advanceTimersByTime(60_000);
    });
    expect(within(open).getByTestId("countdown").textContent).toBe("2 h 41 min left");
  });

  it("says so when nothing is open", async () => {
    server.use(http.get(apiUrl("/reporting/deadlines"), () => HttpResponse.json([])));
    await renderApp("/compliance/reporting");
    expect(await screen.findByText("No reporting deadline is open.")).toBeTruthy();
  });

  it("rejects a response that fails the schema", async () => {
    server.use(
      http.get(apiUrl("/reporting/deadlines"), () =>
        HttpResponse.json([{ ticketId: "nope", regimeId: "finma", ruleId: "full", dueAt: "soon" }]),
      ),
    );
    await renderApp("/compliance/reporting");
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.queryByRole("table")).toBeNull();
  });
});

describe("reporting deadlines: kinds (ADR 0028 PD5)", () => {
  it("labels a legal deadline and a bank target differently", async () => {
    server.use(
      http.get(apiUrl("/reporting/deadlines"), () =>
        HttpResponse.json([
          ...DEADLINES,
          {
            ticketId: "SEC-PDB-48301",
            regimeId: "fadp-art24",
            ruleId: "report",
            dueAt: "2026-10-30T09:42:00Z",
            kind: "target",
          },
        ]),
      ),
    );
    await renderApp("/compliance/reporting");
    const target = await screen.findByRole("link", { name: "SEC-PDB-48301" });
    const targetRow = target.closest("tr") as HTMLElement;
    expect(within(targetRow).getByText("Bank target")).toBeTruthy();
    expect(within(targetRow).queryByText("Legal deadline")).toBeNull();
    const legalRow = screen
      .getByRole("link", { name: "SEC-INC-48213" })
      .closest("tr") as HTMLElement;
    expect(within(legalRow).getByText("Legal deadline")).toBeTruthy();
    expect(within(legalRow).queryByText("Bank target")).toBeNull();
  });
});

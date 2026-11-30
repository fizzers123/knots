import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { serveMe } from "./test/helpers";

const PAGES = [
  "/portal",
  "/portal/report",
  "/portal/access",
  "/portal/firewall",
  "/portal/requests",
  "/portal/requests/SEC-RPT-50120",
] as const;

/**
 * The field labels the e2e specs and operators fill (e2e/tests/04-portal, operators/steps).
 * A window's title never repeats one: the specs find fields by label, and Playwright's label
 * match also reads the window controls' names.
 */
const E2E_LABELS = [
  "Date",
  "Time (optional)",
  "Description",
  "Search the catalog",
  "Start",
  "End",
  "Justification",
  "Service (port and protocol)",
  "Zone name",
];

function crumbs(): string[] {
  const nav = within(screen.getByRole("main")).getByRole("navigation", { name: "Breadcrumb" });
  return within(nav)
    .getAllByRole("listitem")
    .map((item) => item.textContent ?? "");
}

describe("the portal as Workstation windows (RD-026)", { timeout: 20_000 }, () => {
  it.each(PAGES)("%s: the breadcrumb starts with Portal", async (path) => {
    serveMe();
    await renderApp(path);
    await within(screen.getByRole("main")).findByRole("heading", { level: 1 });
    expect(crumbs()[0]).toBe("Portal");
    const nav = within(screen.getByRole("main")).getByRole("navigation", { name: "Breadcrumb" });
    const portal = within(nav).queryByRole("link", { name: "Portal" });
    const isStartPage = path === "/portal";
    if (isStartPage) expect(portal).toBeNull();
    else expect(portal?.getAttribute("href")).toBe("/portal");
  });

  it("shows the start page as three windows that fold but never hide (ADR 0020 U2), the phishing tile first", async () => {
    serveMe();
    await renderApp("/portal");
    const main = within(screen.getByRole("main"));
    await main.findByRole("heading", { level: 1, name: "Staff portal" });
    expect(crumbs()).toEqual(["Portal", "Staff portal"]);
    const report = main.getByRole("region", { name: "Report" });
    expect(
      within(report)
        .getAllByRole("link")
        .map((link) => link.textContent),
    ).toEqual(["Report a phishing mail", "Report a security issue"]);
    expect(report.textContent).toContain("also call the Service Desk");
    expect(
      within(main.getByRole("region", { name: "Request" }))
        .getAllByRole("link")
        .map((link) => link.textContent),
    ).toEqual(["Request access", "Request a firewall rule"]);
    expect(
      within(main.getByRole("region", { name: "Follow up" }))
        .getAllByRole("link")
        .map((link) => link.textContent),
    ).toEqual(["My requests"]);
    expect(main.queryByRole("button", { name: /^Hide / })).toBeNull();
  });

  it.each([
    ["/portal/report", "Report a security issue", "Your security report"],
    ["/portal/access", "Request access", "Your access request"],
    ["/portal/firewall", "Request a firewall rule", "Your firewall request"],
  ])("%s: the step's fields and buttons sit in a window", async (path, title, windowTitle) => {
    serveMe();
    await renderApp(path);
    const main = within(screen.getByRole("main"));
    await main.findByRole("heading", { level: 1, name: title });
    expect(crumbs()).toEqual(["Portal", title]);
    const form = main.getByRole("form", { name: title });
    const window = within(form).getByRole("region", { name: windowTitle });
    expect(within(window).getByRole("heading", { level: 3, name: windowTitle })).toBeTruthy();
    expect(within(window).getByRole("button", { name: "Continue" })).toBeTruthy();
    expect(within(window).getByRole("link", { name: "Cancel" }).getAttribute("href")).toBe(
      "/portal",
    );
    expect(within(form).getAllByRole("heading", { level: 2 })).toHaveLength(1);
    for (const label of E2E_LABELS) {
      expect(windowTitle.toLowerCase(), label).not.toContain(label.toLowerCase());
    }
  });

  it("lists My requests in a window under the page header", async () => {
    serveMe();
    await renderApp("/portal/requests");
    const main = within(screen.getByRole("main"));
    await main.findByRole("heading", { level: 1, name: "My requests" });
    expect(crumbs()).toEqual(["Portal", "My requests"]);
    const window = main.getByRole("region", { name: "Your requests" });
    expect(within(window).getByRole("group", { name: "Show" })).toBeTruthy();
    expect(
      await within(window).findByRole("link", { name: "Phishing mail reported by J. Meier" }),
    ).toBeTruthy();
  });

  it("shows one request as windows, with its ID as the last crumb", async () => {
    serveMe();
    await renderApp("/portal/requests/SEC-RPT-50120");
    const main = within(screen.getByRole("main"));
    await main.findByRole("heading", { level: 1, name: "Phishing mail reported by J. Meier" });
    expect(crumbs()).toEqual(["Portal", "My requests", "SEC-RPT-50120"]);
    const nav = main.getByRole("navigation", { name: "Breadcrumb" });
    expect(within(nav).getByRole("link", { name: "My requests" }).getAttribute("href")).toBe(
      "/portal/requests",
    );
    for (const name of ["Details", "Replies and updates", "Reply"]) {
      expect(main.getByRole("region", { name }), name).toBeTruthy();
    }
    expect(main.getByRole("form", { name: "Reply" })).toBeTruthy();
  });
});

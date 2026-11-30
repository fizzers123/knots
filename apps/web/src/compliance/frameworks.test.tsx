import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { coverage } from "./queries";

const FRAMEWORK = {
  id: "nis2-art21",
  name: "NIS2 Article 21",
  version: "2022",
  controls: [
    {
      id: "nis2-21-2-b",
      title: "Incident handling",
      capabilities: ["detection", "orchestration", "ticketing"],
      evidenceQueries: ["incidents-handled-90d"],
    },
    {
      id: "nis2-21-2-i",
      title: "Access control policies",
      capabilities: ["identity"],
      evidenceQueries: [],
    },
    {
      id: "nis2-21-2-c",
      title: "Business continuity and crisis management",
      capabilities: [],
      evidenceQueries: [],
      outOfScope: true,
    },
  ],
};

function serveFramework() {
  server.use(
    http.get(apiUrl("/compliance/frameworks/:frameworkId"), () => HttpResponse.json(FRAMEWORK)),
  );
}

describe("coverage", () => {
  it("counts in-scope controls with a capability and an evidence query", () => {
    expect(coverage(FRAMEWORK as Parameters<typeof coverage>[0])).toEqual({
      covered: 1,
      total: 2,
      percent: 50,
    });
  });
});

describe("control frameworks list", () => {
  it("is reached from the sidebar by keyboard and shows coverage per framework", async () => {
    const { user } = await renderApp("/");
    const nav = screen.getByRole("navigation", { name: "Main navigation" });
    /**
     * The sidebar says "Control frameworks" before RD-003 and "NIS2 measures" after it
     * (one framework in the fixtures); the page itself is tested below either way.
     */
    const frameworksLinkBeforeOrAfterRd003 = within(nav).getByRole("link", {
      name: /^(Control frameworks|NIS2 measures)$/,
    });
    frameworksLinkBeforeOrAfterRd003.focus();
    await user.keyboard("{Enter}");

    /** One framework: the page is "NIS2 measures", as in the sidebar after RD-003. */
    const pageNamedForTheOneFramework = await screen.findByRole("heading", {
      level: 1,
      name: "NIS2 measures",
    });
    expect(pageNamedForTheOneFramework).toBeTruthy();
    const link = await screen.findByRole("link", { name: "Open NIS2 Article 21" });
    expect(link.getAttribute("href")).toBe("/compliance/frameworks/nis2-art21");
    expect(screen.getByText(/Version 2022/).textContent).toContain("1 control");
    expect(screen.getByText("1 of 1 controls in scope covered (100 %)")).toBeTruthy();
    expect(screen.getByText("Decision support, not legal advice")).toBeTruthy();
  });

  it("has the page header and the frameworks window", async () => {
    await renderApp("/compliance/frameworks");
    const main = screen.getByRole("main");
    const crumbs = await within(main).findByRole("navigation", { name: "Breadcrumb" });
    await waitFor(() => expect(crumbs.textContent).toBe("ComplianceNIS2 measures"));
    expect(within(crumbs).getByText("NIS2 measures").getAttribute("aria-current")).toBe("page");
    const window = within(main).getByRole("region", { name: "Frameworks" });
    expect(within(window).getByRole("link", { name: "Open NIS2 Article 21" })).toBeTruthy();
    expect(
      within(window).getByRole("heading", { level: 3, name: "Open NIS2 Article 21" }),
    ).toBeTruthy();
    expect(within(window).getByRole("heading", { level: 4, name: "Coverage" })).toBeTruthy();
    /** Windows of a compliance page are never hidden (ADR 0020 U2). */
    const hideButton = within(window).queryByRole("button", { name: /^Hide/ });
    expect(hideButton).toBeNull();
  });

  it("says Control frameworks with two or more frameworks", async () => {
    server.use(
      http.get(apiUrl("/compliance/frameworks"), () =>
        HttpResponse.json([
          { ...FRAMEWORK, controls: [] },
          { id: "iso-27001", name: "ISO/IEC 27001", version: "2022", controls: [] },
        ]),
      ),
    );
    await renderApp("/compliance/frameworks");
    const main = screen.getByRole("main");
    expect(await within(main).findByRole("link", { name: "Open ISO/IEC 27001" })).toBeTruthy();
    expect(
      within(main).getByRole("heading", { level: 1, name: "Control frameworks" }),
    ).toBeTruthy();
    const crumbs = within(main).getByRole("navigation", { name: "Breadcrumb" });
    expect(crumbs.textContent).toBe("ComplianceControl frameworks");
  });

  it("shows an error with retry when the API fails", async () => {
    server.use(
      http.get(apiUrl("/compliance/frameworks"), () =>
        HttpResponse.json({ code: "internal", message: "x" }, { status: 500 }),
      ),
    );
    await renderApp("/compliance/frameworks");
    const alert = await screen.findByRole("alert");
    expect(within(alert).getByRole("button", { name: "Try again" })).toBeTruthy();
  });
});

describe("control framework view", () => {
  it("lists controls with capabilities, evidence, gaps and the controls outside scope", async () => {
    serveFramework();
    await renderApp("/compliance/frameworks/nis2-art21");
    expect(await screen.findByRole("heading", { level: 1, name: "NIS2 Article 21" })).toBeTruthy();
    expect(screen.getByText("Decision support, not legal advice")).toBeTruthy();
    expect(screen.getByText("1 of 2 controls in scope covered (50 %)")).toBeTruthy();
    expect(screen.getByRole("meter").getAttribute("value")).toBe("50");

    const table = screen.getByRole("table", {
      name: "Controls in scope with capabilities and evidence",
    });
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(2);

    const handled = within(table).getByRole("row", { name: /Incident handling/ });
    expect(within(handled).getByText("Detection")).toBeTruthy();
    expect(within(handled).getByText("Orchestration")).toBeTruthy();
    expect(within(handled).getByText("Ticketing")).toBeTruthy();
    expect(within(handled).getByLabelText("Evidence query incidents-handled-90d")).toBeTruthy();
    expect(within(handled).getByText("Covered")).toBeTruthy();

    const access = within(table).getByRole("row", { name: /Access control policies/ });
    expect(within(access).getByText("No evidence query")).toBeTruthy();
    expect(within(access).getByText("Gap")).toBeTruthy();

    const outside = screen.getByRole("region", { name: "Outside scope" });
    expect(within(outside).getByText(/Business continuity and crisis management/)).toBeTruthy();
    expect(within(table).queryByText(/Business continuity/)).toBeNull();
  });

  it("keeps the wide table keyboard scrollable at 400px", async () => {
    serveFramework();
    await renderApp("/compliance/frameworks/nis2-art21");
    const region = await screen.findByRole("region", {
      name: "Controls in scope with capabilities and evidence",
    });
    expect(region.getAttribute("tabindex")).toBe("0");
  });

  it("links back to all frameworks from the breadcrumb", async () => {
    serveFramework();
    const { user } = await renderApp("/compliance/frameworks/nis2-art21");
    const main = screen.getByRole("main");
    await within(main).findByRole("heading", { level: 1, name: "NIS2 Article 21" });
    const crumbs = within(main).getByRole("navigation", { name: "Breadcrumb" });
    await waitFor(() => expect(crumbs.textContent).toBe("ComplianceNIS2 measuresNIS2 Article 21"));
    await user.click(within(crumbs).getByRole("link", { name: "NIS2 measures" }));
    expect(await screen.findByRole("heading", { level: 1, name: "NIS2 measures" })).toBeTruthy();
  });

  it("shows coverage, controls and the controls outside scope as windows", async () => {
    serveFramework();
    await renderApp("/compliance/frameworks/nis2-art21");
    const main = screen.getByRole("main");
    await within(main).findByRole("heading", { level: 1, name: "NIS2 Article 21" });
    expect(within(main).getByText("Version 2022")).toBeTruthy();
    const coverage = within(main).getByRole("region", { name: "Coverage" });
    expect(within(coverage).getByRole("meter", { name: "Coverage" })).toBeTruthy();
    const controls = within(main).getByRole("region", { name: "Controls in scope" });
    expect(within(controls).getByText("1 of 2 covered")).toBeTruthy();
    expect(within(controls).getByRole("table")).toBeTruthy();
    for (const name of ["Coverage", "Controls in scope", "Outside scope"]) {
      const window = within(main).getByRole("region", { name });
      expect(within(window).getByRole("heading", { level: 2, name })).toBeTruthy();
      expect(within(window).getByRole("button", { name: `Collapse ${name}` })).toBeTruthy();
      expect(within(window).queryByRole("button", { name: /^Hide/ })).toBeNull();
    }
  });
});

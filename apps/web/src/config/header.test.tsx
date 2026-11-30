import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { serveConfig } from "./test/fixtures";

/**
 * The Workstation page headers of Access configuration (RD-025, ADR 0020 U3): the
 * breadcrumb follows the person's sidebar (Platform for the people who change the rules,
 * Compliance › Owner review for those who approve or audit them), the back links are gone,
 * and the domains, versions and evidence are windows.
 */
const main = () => screen.getByRole("main");

async function open(path: string, heading: string, roles: string[], id: string) {
  serveMe(roles, [], id);
  serveConfig();
  const rendered = await renderApp(path, { entityDrawer: false });
  await within(main()).findByRole("heading", { level: 1, name: heading });
  return rendered;
}

/** The breadcrumb's items as text, once `GET /me` has placed the page. */
async function crumbs(first: string): Promise<string[]> {
  const nav = within(main()).getByRole("navigation", { name: "Breadcrumb" });
  await within(nav).findByText(first);
  return within(nav)
    .getAllByRole("listitem")
    .map((item) => item.textContent ?? "");
}

function current(): HTMLElement {
  const nav = within(main()).getByRole("navigation", { name: "Breadcrumb" });
  const found = nav.querySelector('[aria-current="page"]');
  if (!(found instanceof HTMLElement)) throw new Error("no current page in the breadcrumb");
  return found;
}

describe("access configuration: page headers", { timeout: 20_000 }, () => {
  it.each([
    ["platform_admin", "admin2"],
    ["soc_lead", "pfrei"],
  ])("puts it under Platform for a %s", async (role, id) => {
    await open("/admin/access-config", "Access configuration", [role], id);
    expect(await crumbs("Platform")).toEqual(["Platform", "Access configuration"]);
    expect(current().textContent).toBe("Access configuration");
  });

  it.each([
    ["approver", "sbrunner"],
    ["auditor", "auditor1"],
  ])("puts it under Compliance › Owner review for an %s", async (role, id) => {
    await open("/admin/access-config", "Access configuration", [role], id);
    expect(await crumbs("Compliance")).toEqual([
      "Compliance",
      "Owner review",
      "Access configuration",
    ]);
  });

  it("follows the menu for an approver who is also a platform admin", async () => {
    await open(
      "/admin/access-config",
      "Access configuration",
      ["approver", "platform_admin"],
      "x1",
    );
    expect(await crumbs("Platform")).toEqual(["Platform", "Access configuration"]);
  });

  it("shows each domain as a window with its versions in a window inside", async () => {
    await open("/admin/access-config", "Access configuration", ["platform_admin"], "admin2");
    const domain = await within(main()).findByRole("region", { name: "Access rules (RBAC)" });
    const versions = within(domain).getByRole("region", { name: "Versions" });
    expect(
      await within(versions).findByRole("table", { name: "Versions, newest first" }),
    ).toBeTruthy();
    expect(
      within(domain).getByRole("button", { name: "Collapse Access rules (RBAC)" }),
    ).toBeTruthy();
    expect(within(domain).queryByRole("button", { name: /^Hide / })).toBeNull();
  });

  it("gives a version its trail, its status and its pages, without a back link", async () => {
    await open(
      "/admin/access-config/rbac/versions/2",
      "Access rules (RBAC), version 2",
      ["auditor"],
      "auditor1",
    );
    expect(await crumbs("Compliance")).toEqual([
      "Compliance",
      "Owner review",
      "Access configuration",
      "Access rules (RBAC)",
      "Version 2",
    ]);
    const nav = within(main()).getByRole("navigation", { name: "Breadcrumb" });
    expect(
      within(nav).getByRole("link", { name: "Access configuration" }).getAttribute("href"),
    ).toBe("/admin/access-config");
    expect(current().textContent).toBe("Version 2");
    for (const name of [
      "Diff against PROD",
      "Impact report",
      "What would this person see and do",
      "Evidence bundle",
    ]) {
      expect(await within(main()).findByRole("link", { name })).toBeTruthy();
    }
    expect(within(main()).queryByRole("link", { name: /^Back to/ })).toBeNull();
    for (const name of [
      "Version and hashes",
      "Life cycle",
      "Validation",
      "Guardrails and access suite",
      "Shadow evaluation",
      "Documents",
    ]) {
      expect(within(main()).getByRole("region", { name })).toBeTruthy();
    }
  });

  it("leaves the evidence link out for a SOC lead, as before", async () => {
    await open(
      "/admin/access-config/rbac/versions/2",
      "Access rules (RBAC), version 2",
      ["soc_lead"],
      "pfrei",
    );
    expect(await within(main()).findByRole("link", { name: "Impact report" })).toBeTruthy();
    expect(within(main()).queryByRole("link", { name: "Evidence bundle" })).toBeNull();
  });

  it("shows the evidence bundle as windows under the version", async () => {
    await open(
      "/admin/access-config/rbac/versions/2/evidence",
      "Evidence bundle of version 2",
      ["auditor"],
      "auditor1",
    );
    expect(await crumbs("Compliance")).toEqual([
      "Compliance",
      "Owner review",
      "Access configuration",
      "Access rules (RBAC)",
      "Version 2",
      "Evidence bundle",
    ]);
    const nav = within(main()).getByRole("navigation", { name: "Breadcrumb" });
    expect(within(nav).getByRole("link", { name: "Version 2" }).getAttribute("href")).toBe(
      "/admin/access-config/rbac/versions/2",
    );
    for (const name of [
      "The version",
      "Structural diff",
      "Validation",
      "Impact report",
      "Shadow evaluation",
      "Owner approvals",
      "The gate as the promoter passed it",
      "Activations",
      "Processes that loaded it",
    ]) {
      expect(await within(main()).findByRole("region", { name })).toBeTruthy();
    }
    expect(within(main()).queryByRole("link", { name: /^Back to/ })).toBeNull();
  });

  it.each([
    ["/admin/access-config/rbac/versions/2/diff?against=1", "Version 2 against v1", "Diff"],
    ["/admin/access-config/rbac/versions/2/impact", "Impact report of version 2", "Impact report"],
  ])("puts %s under its version", async (path, heading, last) => {
    await open(path, heading, ["platform_admin"], "admin2");
    expect(await crumbs("Platform")).toEqual([
      "Platform",
      "Access configuration",
      "Access rules (RBAC)",
      "Version 2",
      last,
    ]);
    expect(within(main()).queryByRole("link", { name: /^Back to/ })).toBeNull();
  });

  it.each([
    ["/admin/access-config/rbac/simulation", "What would this person see and do"],
    ["/admin/access-config/rbac/as-of", "Rules in force at a time"],
  ])("puts %s under the domain", async (path, heading) => {
    await open(path, heading, ["auditor"], "auditor1");
    expect(await crumbs("Compliance")).toEqual([
      "Compliance",
      "Owner review",
      "Access configuration",
      "Access rules (RBAC)",
      heading,
    ]);
    await waitFor(() => expect(within(main()).getAllByRole("form")).toHaveLength(1));
  });

  it("shows no place and no request for a role without access", async () => {
    await open("/admin/access-config", "Access configuration", ["analyst_l1"], "avogel");
    expect(await within(main()).findByText(/Your role has no access to it/)).toBeTruthy();
    expect(await crumbs("Access configuration")).toEqual(["Access configuration"]);
  });
});

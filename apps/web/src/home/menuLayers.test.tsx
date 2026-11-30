import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";

/**
 * The rendered Platform group (NB-070, ADR 0021 section 8): Capabilities, Pipeline,
 * Topology, Access configuration, Automation rules and Tag catalog, without the layer
 * sub-headings of BD-007 (the capability page holds Bronze, Silver and Gold). The pages
 * per role are tested in ./menu.test.ts and src/shell/groupSidebar.test.ts; this covers
 * what the sidebar renders.
 */
async function section(name: string): Promise<HTMLElement> {
  const nav = screen.getByRole("navigation", { name: "Main navigation" });
  return within(nav).findByRole("region", { name });
}

function links(region: HTMLElement): string[] {
  return within(region)
    .getAllByRole("link")
    .map((link) => `${link.textContent ?? ""} ${link.getAttribute("href") ?? ""}`);
}

describe("the Platform group", { timeout: 20_000 }, () => {
  it("lists a platform admin's pages, AN-036's CTI sources (AN-041) among them, without layer headings", async () => {
    serveMe(["platform_admin"], [], "admin1");
    await renderApp("/");
    const platform = await section("Platform");
    expect(within(platform).queryAllByRole("heading", { level: 3 })).toEqual([]);
    expect(links(platform)).toEqual([
      "Capabilities /admin/capabilities",
      "Pipeline /admin/layers",
      "Topology /admin/topology",
      "CTI sources /cti/instances",
      "Access configuration /admin/access-config",
      "Automation rules /admin/automations",
    ]);
  });

  it("gives auditors Capabilities, Pipeline, Topology and the CTI sources (AN-041) in the Platform group, folded by default and read only", async () => {
    serveMe(["auditor"], [], "auditor1");
    await renderApp("/");
    const platform = await section("Platform");
    const toggle = within(platform).getByRole("button", { name: "Platform" });
    expect(
      document.getElementById(toggle.getAttribute("aria-describedby") ?? "")?.textContent,
    ).toBe("read only");
    await userEvent.setup().click(toggle);
    expect(within(platform).queryAllByRole("heading", { level: 3 })).toEqual([]);
    expect(links(platform)).toEqual([
      "Capabilities /admin/capabilities",
      "Pipeline /admin/layers",
      "Topology /admin/topology",
      "CTI sources /cti/instances",
    ]);
  });

  it("shows no layer heading to anyone", async () => {
    serveMe(["analyst_l2"], ["soc-l2"], "rkeller");
    await renderApp("/");
    await section("Compliance");
    await section("Detection and response");
    const nav = screen.getByRole("navigation", { name: "Main navigation" });
    for (const name of ["Bronze", "Silver", "Gold"]) {
      expect(within(nav).queryByRole("heading", { name })).toBeNull();
    }
  });
});

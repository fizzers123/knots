import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import {
  HUBER,
  LAPTOP,
  OFFICE_CLIENTS,
  RULE_88,
  RULE_88_NAME,
  RULE_88_PROVENANCE,
  STEINER_COMMENT,
  serveGraph,
} from "./test/graph";

const entityPath = (id: string) => `/entities/${encodeURIComponent(id)}`;

async function openPage(id: string) {
  const rendered = await renderApp(entityPath(id));
  const main = screen.getByRole("main");
  return { ...rendered, main };
}

describe("entity page", () => {
  it("shows type, title, sources, fields, actions and related entities", async () => {
    serveGraph();
    const { main } = await openPage(LAPTOP);

    const title = await within(main).findByRole("heading", { level: 1, name: "LAPTOP-ZH-0412" });
    expect(within(main).getByText("Device")).toBeTruthy();
    expect(within(main).getByText(LAPTOP)).toBeTruthy();

    const sources = within(main).getByRole("region", { name: "Sources" });
    const knownConnectorAsProductName = "Microsoft Defender for Endpoint";
    const unknownConnectorAsItsId = "fortinac";
    await within(sources).findByText(knownConnectorAsProductName);
    expect(within(sources).getByText(unknownConnectorAsItsId)).toBeTruthy();

    const fields = within(main).getByRole("region", { name: "Fields" });
    expect(within(fields).getByText("Operating system").nextElementSibling?.textContent).toBe(
      "Windows 11",
    );
    expect(within(fields).getByText("Isolated").nextElementSibling?.textContent).toBe("Yes");

    const actions = within(main).getByRole("region", { name: "Actions" });
    const fixtureActionTakingDeviceIds = "Isolate device";
    await within(actions).findByText(fixtureActionTakingDeviceIds);
    expect(within(actions).getByText("High risk")).toBeTruthy();
    expect(within(actions).getByText("Dry run available")).toBeTruthy();

    const related = within(main).getByRole("region", { name: "Related entities" });
    const zones = await within(related).findByRole("list", { name: /Located in/ });
    const link = within(zones).getByRole("link", { name: "Office-Clients" });
    expect(link.getAttribute("href")).toBe(
      `${entityPath(OFFICE_CLIENTS)}?entityTrail=${encodeURIComponent(JSON.stringify([LAPTOP]))}`,
    );

    const deviceProvenance = within(main).queryByRole("region", { name: "Provenance" });
    expect(deviceProvenance).toBeNull();
    const sectionHeadingsBelowTheH1 = within(main).getAllByRole("heading", { level: 2 });
    expect(sectionHeadingsBelowTheH1.length).toBeGreaterThan(3);
    expect(document.activeElement).toBe(title);
  });

  it("shows the provenance of a rule with its request ticket, owners and approvals", async () => {
    serveGraph();
    const { main } = await openPage(RULE_88);
    const provenance = await within(main).findByRole("region", { name: "Provenance" });

    const ticket = await within(provenance).findByRole("link", { name: "FW-REQ-31402" });
    const requestHrefKeepingTheEntityTrailForBug3 = ticket.getAttribute("href");
    expect(requestHrefKeepingTheEntityTrailForBug3).toBe(
      `/tickets/FW-REQ-31402?entityTrail=${encodeURIComponent(JSON.stringify([RULE_88]))}`,
    );
    expect(within(provenance).getByText(RULE_88_PROVENANCE.reason)).toBeTruthy();
    expect(await within(provenance).findByRole("link", { name: "R. Huber" })).toBeTruthy();
    expect(await within(provenance).findByText("Network Security")).toBeTruthy();
    expect(within(provenance).getByText("Dec 31, 2026")).toBeTruthy();

    const approvals = within(provenance).getByRole("list");
    const approval = within(approvals).getByRole("listitem");
    expect(approval.textContent).toContain("Step 1");
    expect(approval.textContent).toContain("Approved by");
    expect(approval.textContent).toContain("on Mar 15, 2022");
    const steiner = await within(approval).findByRole("link", { name: "M. Steiner" });
    expect(steiner.getAttribute("aria-describedby")).toBeTruthy();
    expect(
      document.getElementById(steiner.getAttribute("aria-describedby") ?? "")?.textContent,
    ).toBe(STEINER_COMMENT);
  });

  it("warns when a rule has no request ticket or no provenance at all", async () => {
    serveGraph({ [RULE_88]: { ...RULE_88_PROVENANCE, requestTicketId: null, approvals: [] } });
    const { main } = await openPage(RULE_88);
    const provenance = await within(main).findByRole("region", { name: "Provenance" });
    await within(provenance).findByText(
      "No request ticket created this object. It needs recertification.",
    );
    expect(within(provenance).queryByRole("link", { name: /FW-REQ/ })).toBeNull();
    expect(within(provenance).getByText("No approvals recorded.")).toBeTruthy();
  });

  it("says so when no provenance is recorded", async () => {
    serveGraph({ [RULE_88]: null });
    const { main } = await openPage(RULE_88);
    await within(main).findByText("No provenance is recorded for this object.");
  });

  it("degrades one failing section, not the whole drawer", async () => {
    serveGraph();
    server.use(
      http.get(apiUrl("/entities/:entityId/neighbourhood"), () =>
        HttpResponse.json({ code: "unavailable", message: "down" }, { status: 503 }),
      ),
    );
    const { main } = await openPage(RULE_88);
    const related = await within(main).findByRole("region", { name: "Related entities" });
    await within(related).findByText("This section could not be loaded.");
    expect(within(related).getByRole("button", { name: "Try again" })).toBeTruthy();
    expect(within(main).getByRole("region", { name: "Fields" })).toBeTruthy();
    await within(main).findByRole("link", { name: "FW-REQ-31402" });
  });

  it("handles unknown and invalid entity ids", async () => {
    serveGraph();
    await openPage("device:does-not-exist");
    await screen.findByText("This entity does not exist or you may not see it.");
  });

  it("rejects an id that is not a valid entity reference without calling the API", async () => {
    const requested: string[] = [];
    server.events.on("request:start", ({ request }) => {
      if (request.url.includes("/entities/")) requested.push(request.url);
    });
    await openPage("not-an-entity");
    await screen.findByText("This is not a valid entity reference.");
    expect(requested).toEqual([]);
    server.events.removeAllListeners("request:start");
  });

  it("rejects a response that fails the contract schema", async () => {
    server.use(
      http.get(apiUrl("/entities/:entityId"), () =>
        HttpResponse.json({ id: RULE_88, kind: "spaceship", displayName: "x" }),
      ),
    );
    await openPage(RULE_88);
    await screen.findByText("The entity could not be loaded.");
    expect(screen.getByRole("button", { name: "Try again" })).toBeTruthy();
  });

  it("encodes characters that would break the API path", async () => {
    const seen: string[] = [];
    server.use(
      http.get(apiUrl("/entities/:entityId"), ({ request }) => {
        seen.push(new URL(request.url).pathname);
        return HttpResponse.json({ code: "not_found", message: "x" }, { status: 404 });
      }),
    );
    await openPage("file:report?.zip#1");
    await screen.findByText("This entity does not exist or you may not see it.");
    expect(seen).toContain("/api/v1/entities/file:report%3F.zip%231");
  });
});

describe("walking the graph on the entity page", () => {
  it("pushes each step onto the back stack and walks back with the back link", async () => {
    serveGraph();
    const { user, router, main } = await openPage(LAPTOP);
    await user.click(await within(main).findByRole("link", { name: "Office-Clients" }));
    await within(main).findByRole("heading", { level: 1, name: "Office-Clients" });

    await user.click(await within(main).findByRole("link", { name: RULE_88_NAME }));
    await within(main).findByRole("heading", { level: 1, name: RULE_88_NAME });
    expect(router.state.location.pathname).toBe(entityPath(RULE_88));
    expect(router.state.location.search).toEqual({ entityTrail: [LAPTOP, OFFICE_CLIENTS] });

    await user.click(within(main).getByRole("link", { name: "Back to Office-Clients" }));
    await within(main).findByRole("heading", { level: 1, name: "Office-Clients" });
    expect(router.state.location.search).toEqual({ entityTrail: [LAPTOP] });

    await user.click(within(main).getByRole("link", { name: "Back to LAPTOP-ZH-0412" }));
    await within(main).findByRole("heading", { level: 1, name: "LAPTOP-ZH-0412" });
    expect(router.state.location.search).toEqual({});
    expect(within(main).queryByRole("link", { name: /^Back to/ })).toBeNull();
  });

  it("ignores back stack entries that are not entity ids", async () => {
    serveGraph();
    const trail = encodeURIComponent(JSON.stringify(["not an id", 42, "/etc/passwd", HUBER]));
    await renderApp(`${entityPath(RULE_88)}?entityTrail=${trail}`);
    const back = await screen.findByRole("link", { name: "Back to R. Huber" });
    expect(back.getAttribute("href")).toBe(entityPath(HUBER));
  });
});

describe("layout", () => {
  /** Read from disk: Vitest replaces imported CSS (even ?raw) with an empty string. */
  const css = (file: string) => readFileSync(resolve(import.meta.dirname, file), "utf8");

  it("docks the drawer in the app frame at 1280px and takes the full width at 400px", () => {
    const drawer = css("EntityDrawer.module.css");
    expect(drawer).toMatch(/\.drawer \{[^}]*top: var\(--layout-topbar-height\)/);
    expect(drawer).toMatch(/\.drawer \{[^}]*width: min\(32rem, 100%\)/);
    expect(drawer).toMatch(/@media \(max-width: 63\.99rem\)[\s\S]*\.drawer \{[^}]*width: 100%/);
    const panel = css("EntityPanel.module.css");
    expect(panel).toContain("overflow-wrap: anywhere");
  });
});

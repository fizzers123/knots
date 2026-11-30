import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { screen, within } from "@testing-library/react";
import { schemas } from "@vibesoar/contracts-ts";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { applyTheme } from "../shell/theme";
import { renderApp } from "../shell/test/render";
import { suggestActions, withCatalog } from "./suggestions";
import { actions, sections, serveTicketStory, ticket, TICKET_ID } from "./test/fixtures";

/**
 * The shell's offline accessibility checks (src/shell/a11y.test.tsx), applied to the
 * ticket page, plus the layout rules for 1280px and 400px. The page's CSS is read from
 * disk: Vitest replaces imported CSS (even ?raw) with an empty string.
 */
const css = readFileSync(resolve(import.meta.dirname, "TicketPage.module.css"), "utf8");
/** The Context window's tabs are the kit's (RD-021): their strip scrolls in its window. */
const tabsCss = readFileSync(resolve(import.meta.dirname, "../ui/Tabs.module.css"), "utf8");

const request = schemas.GetTicketResponse.parse({
  ...ticket,
  id: "ACC-REQ-48258",
  type: "access_request",
  title: "Payments Hub: release payments for Jana Meier",
  state: "waiting_for_approval",
  requesterId: "jmeier",
  sla: [],
});

type Page = "incident" | "request" | "resolve dialog";

async function openTicket(page: Page = "incident") {
  if (page === "request") {
    serveTicketStory({ ticket: request, sections: [] });
    const rendered = await renderApp(`/tickets/${request.id}`);
    await screen.findByRole("heading", { level: 1, name: request.title });
    await screen.findByText("Approval and progress");
    return rendered;
  }
  serveTicketStory();
  const rendered = await renderApp(`/tickets/${TICKET_ID}`);
  await screen.findByRole("heading", { level: 1, name: ticket.title });
  await screen.findAllByRole("link", { name: "Jana Meier" });
  await screen.findAllByText("Block IP on the firewall");
  await screen.findByRole("region", { name: "Summary" });
  if (page === "resolve dialog") {
    await rendered.user.click(await screen.findByRole("button", { name: "Resolve…" }));
    await screen.findByRole("dialog");
  }
  return rendered;
}

const NAMED_ROLES = [
  "button",
  "link",
  "combobox",
  "tab",
  "tabpanel",
  "region",
  "complementary",
  "dialog",
  "group",
  "textbox",
];
const PAGES: Page[] = ["incident", "request", "resolve dialog"];

describe.each(["light", "dark"] as const)("ticket page accessibility, %s theme", (theme) => {
  beforeEach(() => {
    applyTheme(theme);
  });

  afterEach(() => {
    applyTheme("system");
  });

  it("is applied to the document", () => {
    expect(document.documentElement.dataset.theme).toBe(theme);
  });

  it("traps focus in the resolve dialog and returns it on Escape", async () => {
    const { user } = await openTicket("resolve dialog");
    const dialog = screen.getByRole("dialog");
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    expect(dialog.contains(document.activeElement)).toBe(true);
    for (let i = 0; i < 5; i += 1) {
      await user.tab();
      expect(dialog.contains(document.activeElement)).toBe(true);
    }
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Resolve…" }));
  });

  it("makes every summary term a button named by the tab it opens; the window controls name the window", async () => {
    await openTicket();
    const summary = screen.getByRole("region", { name: "Summary" });
    const terms = within(summary).getAllByRole("term");
    expect(terms.length).toBeGreaterThan(0);
    for (const term of terms) {
      expect(within(term).getByRole("button").textContent).toMatch(/\(open the .+ tab\)$/);
    }
    for (const button of within(summary).getAllByRole("button")) {
      expect(
        button.closest("dt") !== null || /Summary/.test(button.getAttribute("aria-label") ?? ""),
      ).toBe(true);
    }
  });

  it.each(PAGES.flatMap((page) => NAMED_ROLES.map((role) => [page, role] as const)))(
    "%s: gives every %s an accessible name",
    async (page, role) => {
      await openTicket(page);
      const all = screen.queryAllByRole(role);
      const named = screen.queryAllByRole(role, { name: /\S/ });
      expect(named.length).toBe(all.length);
    },
  );

  it.each(PAGES)("%s: labels every form control", async (page) => {
    await openTicket(page);
    for (const control of document.querySelectorAll("input, select, textarea")) {
      const id = control.getAttribute("id");
      const forLabelOrWrappingLabel =
        (id === null ? null : document.querySelector(`label[for="${id}"]`)) ??
        control.closest("label");
      expect(forLabelOrWrappingLabel?.textContent?.trim(), control.outerHTML).toBeTruthy();
    }
  });

  it.each(PAGES)("%s: uses unique ids and valid id references", async (page) => {
    await openTicket(page);
    const ids = [...document.querySelectorAll("[id]")].map((el) => el.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const attr of ["aria-labelledby", "aria-describedby", "aria-controls", "for"]) {
      for (const el of document.querySelectorAll(`[${attr}]`)) {
        for (const ref of (el.getAttribute(attr) ?? "").split(/\s+/)) {
          expect(document.getElementById(ref), `${attr}=${ref}`).not.toBeNull();
        }
      }
    }
  });

  it.each(PAGES)("%s: has one h1 and never skips a heading level", async (page) => {
    await openTicket(page);
    const main = screen.getByRole("main");
    expect(main.querySelectorAll("h1")).toHaveLength(1);
    let previous = 1;
    for (const heading of main.querySelectorAll("h1, h2, h3, h4, h5, h6")) {
      const level = Number(heading.tagName.slice(1));
      expect(level, heading.textContent ?? "").toBeLessThanOrEqual(previous + 1);
      previous = level;
    }
  });

  it.each(PAGES)(
    "%s: only puts list items inside lists and never uses a positive tabindex",
    async (page) => {
      await openTicket(page);
      for (const list of document.querySelectorAll("ul, ol")) {
        for (const child of list.children) expect(child.tagName).toBe("LI");
      }
      for (const el of document.querySelectorAll("[tabindex]")) {
        expect(Number(el.getAttribute("tabindex"))).toBeLessThanOrEqual(0);
      }
    },
  );

  it("makes scrollable tables reachable by keyboard", async () => {
    await openTicket();
    const regions = document.querySelectorAll('[role="region"]');
    expect(regions.length).toBeGreaterThan(0);
    for (const region of regions) expect(region.getAttribute("tabindex")).toBe("0");
  });
});

describe("layout (1280px and 400px)", () => {
  it("puts the rail beside the main column only on wide screens", () => {
    expect(css).toMatch(/@media \(min-width: 75rem\)\s*\{\s*\.layout\s*\{[^}]*20rem/);
  });

  it("stacks the zone diagram and tightens padding on narrow screens", () => {
    expect(css).toMatch(
      /@media \(max-width: 40rem\)[\s\S]*\.flow\s*\{\s*grid-template-columns: minmax\(0, 1fr\)/,
    );
  });

  it("lets wide content scroll inside its box instead of the page, with no fixed width above 400px outside a media query", () => {
    expect(tabsCss).toMatch(/\.list\s*\{[^}]*overflow-x: auto/);
    expect(css).toMatch(/\.tableScroll\s*\{[^}]*overflow-x: auto/);
    const outsideMediaQueries = css.replace(/@media[^{]*\{(?:[^{}]*\{[^}]*\})*[^}]*\}/g, "");
    for (const match of outsideMediaQueries.matchAll(/(?:^|[^-])width:\s*([\d.]+)(rem|px)/g)) {
      const px = Number(match[1]) * (match[2] === "rem" ? 16 : 1);
      expect(px, match[0]).toBeLessThanOrEqual(400);
    }
  });
});

describe("suggested actions", () => {
  it("derives suggestions from the context and keeps only catalog actions", () => {
    const suggestions = suggestActions(sections);
    expect(suggestions.map((s) => s.actionId)).toEqual([
      "firewall.block_ip",
      "endpoint.block_ioc",
      "mail.purge",
      "mail.block_sender",
      "entra.revoke_sessions",
      "directory.reset_password",
      "vuln.start_scan",
    ]);
    expect(suggestions[0]?.targets).toEqual(["ip:203.0.113.47"]);
    expect(withCatalog(suggestions, actions).map((s) => s.actionId)).toEqual([
      "firewall.block_ip",
      "endpoint.block_ioc",
      "mail.purge",
      "entra.revoke_sessions",
    ]);
  });

  it("suggests isolation for a device with alerts that is not isolated", () => {
    const changed = sections.map((s) =>
      s.kind === "endpoint"
        ? {
            ...s,
            data: {
              devices: [
                { deviceId: "device:laptop-zh-0412", isolated: false, alerts: [{ id: "a" }] },
              ],
            },
          }
        : s,
    );
    expect(suggestActions(changed)[0]).toEqual({
      actionId: "endpoint.isolate",
      reason: "deviceNotIsolated",
      targets: ["device:laptop-zh-0412"],
    });
    expect(suggestActions([])).toEqual([]);
  });
});

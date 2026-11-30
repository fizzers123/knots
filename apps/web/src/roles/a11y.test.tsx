import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse, type JsonBodyType } from "msw";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { applyTheme } from "../shell/theme";
import { resetPendingOnLoad } from "./pending";
import { MSTEINER, PFREI, serveRoles } from "./test/fixtures";

/**
 * Offline accessibility checks of role activation (LV-041), in the light and the dark
 * theme, following src/shell/a11y.test.tsx: names, labels, unique ids and valid
 * references, decorative icons hidden, no inline style, one h1 without skipped levels on
 * the page. Covers the switcher closed and open (active, eligible, conflict), the
 * activation dialog (fields, validation errors, step-up), the expiry notice, the banner
 * and "My role activations".
 */
const NAMED_ROLES = ["button", "link", "combobox", "textbox", "group", "dialog", "table", "note"];

function check(root: HTMLElement) {
  for (const role of NAMED_ROLES) {
    const all = within(root).queryAllByRole(role);
    const named = within(root).queryAllByRole(role, { name: /\S/ });
    expect(named.length, role).toBe(all.length);
  }
  for (const control of root.querySelectorAll("input, select, textarea")) {
    const id = control.getAttribute("id");
    const labelled =
      (id !== null && document.querySelector(`label[for="${id}"]`) !== null) ||
      control.hasAttribute("aria-label") ||
      control.hasAttribute("aria-labelledby");
    expect(labelled, control.outerHTML).toBe(true);
  }
  const ids = [...document.querySelectorAll("[id]")].map((element) => element.id);
  expect(new Set(ids).size).toBe(ids.length);
  for (const element of root.querySelectorAll(
    "[aria-describedby], [aria-labelledby], [aria-controls]",
  )) {
    for (const attribute of ["aria-describedby", "aria-labelledby", "aria-controls"]) {
      for (const ref of (element.getAttribute(attribute) ?? "").split(/\s+/).filter(Boolean)) {
        expect(document.getElementById(ref), `${attribute}=${ref}`).not.toBeNull();
      }
    }
  }
  for (const svg of root.querySelectorAll("svg")) {
    expect(svg.getAttribute("aria-hidden"), "svg").toBe("true");
  }
  expect(root.querySelector("[style]")).toBeNull();
}

function headingProblems(root: HTMLElement): string[] {
  const levels = [...root.querySelectorAll("h1, h2, h3, h4, h5, h6")].map((h) =>
    Number(h.tagName.slice(1)),
  );
  const problems: string[] = [];
  if (levels.filter((level) => level === 1).length !== 1) problems.push("not exactly one h1");
  levels.forEach((level, index) => {
    const previous = levels[index - 1];
    if (previous !== undefined && level > previous + 1) problems.push(`h${previous} → h${level}`);
  });
  return problems;
}

function header(): HTMLElement {
  return screen.getByRole("banner");
}

beforeEach(() => {
  window.sessionStorage.clear();
  resetPendingOnLoad();
});

describe.each(["light", "dark"] as const)("LV-041 role activation, %s theme", (theme) => {
  beforeEach(() => applyTheme(theme));
  afterEach(() => applyTheme("system"));

  it("the switcher closed and open, with the banner", async () => {
    serveRoles({ ...PFREI, demoPasswordOnly: true });
    const { user } = await renderApp("/");
    const button = await screen.findByRole("button", { name: "Working as" });
    check(header());
    await user.click(button);
    const panel = screen.getByRole("group", { name: "Your roles" });
    expect(button.getAttribute("aria-controls")).toBe(panel.id);
    check(header());
    expect(within(header()).getByRole("note", { name: "Environment" }).textContent).toContain(
      "Demo: no MFA",
    );
  });

  it("the conflict hint describes the disabled Activate button", async () => {
    serveRoles(MSTEINER);
    const { user } = await renderApp("/");
    await user.click(await screen.findByRole("button", { name: "Working as" }));
    const activate = screen.getByRole("button", { name: "Activate Auditor" });
    expect(activate.getAttribute("aria-describedby")).not.toBeNull();
    check(header());
  });

  it("the activation dialog: modal, named, described, labelled, focus inside, errors tied to fields, the step-up link focused", async () => {
    serveRoles(PFREI);
    const { user } = await renderApp("/");
    await user.click(await screen.findByRole("button", { name: "Working as" }));
    await user.click(screen.getByRole("button", { name: "Activate SOC lead" }));
    const dialog = screen.getByRole("dialog", { name: "Activate a role" });
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    expect(dialog.getAttribute("aria-describedby")).not.toBeNull();
    expect(dialog.contains(document.activeElement)).toBe(true);
    check(dialog);
    await user.click(within(dialog).getByRole("button", { name: "Activate" }));
    const field = within(dialog).getByRole("textbox", { name: "Justification" });
    expect(field.getAttribute("aria-invalid")).toBe("true");
    expect(field.getAttribute("aria-describedby")).toMatch(/error/);
    check(dialog);
    for (let i = 0; i < 12; i += 1) {
      await user.tab();
      expect(dialog.contains(document.activeElement)).toBe(true);
    }
    await user.type(field, "Lead the late shift");
    await user.click(within(dialog).getByRole("button", { name: "Activate" }));
    const group = within(dialog).getByRole("group", { name: "Confirm your sign-in" });
    expect(document.activeElement).toBe(
      within(group).getByRole("link", { name: "Confirm sign-in" }),
    );
    check(dialog);
  });

  it("the expiry notice and live region", async () => {
    const api = serveRoles({ ...PFREI, active: { analyst_l2: 6, soc_lead: 1 / 3600 } });
    await renderApp("/");
    await screen.findByRole("button", { name: "Working as" });
    api.set(PFREI);
    await waitFor(
      () => expect(screen.getAllByText("SOC lead ended: the time box ran out.")).toHaveLength(2),
      { timeout: 6000 },
    );
    check(header());
  }, 15_000);

  it("my role activations", async () => {
    serveRoles(PFREI);
    server.use(
      http.get(apiUrl("/role-activations"), () =>
        HttpResponse.json({
          items: [
            {
              id: "8e2a4c6b-1d3f-4a5b-8c7d-9e0f1a2b3c4d",
              userId: "pfrei",
              role: "soc_lead",
              reason: "requested",
              sessionId: "5b9d1f3a-2c4e-4d6f-8a0b-1c3e5a7b9d2f",
              startedAt: "2026-10-30T06:00:00Z",
              expiresAt: "2026-10-30T14:00:00Z",
              justification: "Lead the late shift",
              ticketId: "SEC-INC-48252",
            },
          ],
          nextCursor: null,
        } as JsonBodyType),
      ),
    );
    await renderApp("/roles/activations", { entityDrawer: false });
    const main = screen.getByRole("main");
    await within(main).findByRole("table", { name: "Role activations, newest first" });
    check(main);
    expect(headingProblems(main)).toEqual([]);
  });
});

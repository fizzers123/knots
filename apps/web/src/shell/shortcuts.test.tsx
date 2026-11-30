import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import {
  assertSafeShortcut,
  matchShortcut,
  ShortcutRegistryError,
  startsSequence,
  type Shortcut,
} from "./shortcuts";
import { apiUrl, server } from "./test/server";
import { renderApp } from "./test/render";

/**
 * Keyboard shortcuts (UX WP3): the registry, `?` help, the `g` sequences, and the rules
 * (never in fields or dialogs, never for approve, run or state changes).
 */
const QUEUES = [
  { id: "mine", name: "Assigned to me", kind: "assigned_to_me", count: 2 },
  {
    id: "soc-l1",
    name: "SOC L1",
    kind: "group",
    capability: "detection",
    topic: "detection_response",
    count: 9,
  },
  {
    id: "soc-l2",
    name: "SOC L2",
    kind: "group",
    capability: "detection",
    topic: "detection_response",
    count: 7,
  },
];

function serveQueues() {
  server.use(http.get(apiUrl("/queues"), () => HttpResponse.json(QUEUES)));
}

const pathname = (router: { state: { location: { pathname: string } } }) =>
  router.state.location.pathname;

/** Waits until the menu shows the queues, so the `g` shortcuts are registered. */
async function queuesLoaded() {
  const nav = screen.getByRole("navigation", { name: "Main navigation" });
  await within(nav).findByRole("link", { name: /^Assigned to me/ });
}

describe("registry rules", () => {
  const go: Shortcut = {
    id: "go-x",
    keys: ["g", "x"],
    labelKey: "k",
    group: "global",
    run: () => {},
  };
  const listedOnlyHandledElsewhere: Shortcut = {
    id: "list-help",
    keys: ["h"],
    labelKey: "k",
    group: "list",
  };

  it("matches complete sequences of shortcuts that run something", () => {
    expect(matchShortcut([go], ["g", "x"])).toBe(go);
    expect(matchShortcut([go], ["x"])).toBeUndefined();
    expect(matchShortcut([listedOnlyHandledElsewhere], ["h"])).toBeUndefined();
    expect(startsSequence([go], "g")).toBe(true);
    expect(startsSequence([go], "x")).toBe(false);
  });

  it("refuses shortcuts for decisions, runs and state changes", () => {
    for (const id of ["approve-request", "reject", "run-action", "resolve-case", "state-next"]) {
      expect(() => assertSafeShortcut({ ...go, id }), id).toThrow(ShortcutRegistryError);
    }
    expect(() => assertSafeShortcut({ ...go, id: "go-approvals" })).not.toThrow();
  });
});

describe("app shortcuts", () => {
  it("goes to Assigned to me, the caller's own team (not the first by name) and Approvals with g a, g q and g p", async () => {
    serveQueues();
    const { user, router } = await renderApp("/");
    await queuesLoaded();
    await user.keyboard("ga");
    await waitFor(() => expect(pathname(router)).toBe("/queues/mine"));
    await user.keyboard("gq");
    await waitFor(() => expect(pathname(router)).toBe("/queues/soc-l2"));
    await user.keyboard("gp");
    await waitFor(() => expect(pathname(router)).toBe("/approvals"));
  });

  it("ignores keys typed into a field", async () => {
    serveQueues();
    const { user, router } = await renderApp("/");
    await queuesLoaded();
    const search = screen.getByRole("combobox", {
      name: "Search work items, devices, users and more",
    });
    await user.click(search);
    await user.keyboard("ga?");
    expect((search as HTMLInputElement).value).toBe("ga?");
    expect(pathname(router)).toBe("/");
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("consumes the a of g a, so the work item page never assigns on it", async () => {
    serveQueues();
    const { user, router } = await renderApp("/tickets/SEC-INC-48213");
    await queuesLoaded();
    await screen.findByRole("heading", { level: 1 });
    await user.keyboard("ga");
    await waitFor(() => expect(pathname(router)).toBe("/queues/mine"));
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("forgets a started sequence after another key", async () => {
    serveQueues();
    const { user, router } = await renderApp("/");
    await queuesLoaded();
    await user.keyboard("gxa");
    expect(pathname(router)).toBe("/");
  });

  it("opens the help with ? and lists the active shortcuts, never a decision, run or state change and no list or ticket keys at home; no shortcut fires while it is open; Escape closes it", async () => {
    serveQueues();
    const { user } = await renderApp("/");
    await queuesLoaded();
    const button = screen.getByRole("button", { name: /^Account and settings/ });
    button.focus();
    await user.keyboard("?");
    const dialog = screen.getByRole("dialog", { name: "Keyboard shortcuts" });
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    const everywhere = within(dialog).getByRole("region", { name: "Everywhere" });
    const terms = within(everywhere)
      .getAllByRole("term")
      .map((term) => term.textContent);
    expect(terms).toEqual(["?", "/", "gthena", "gthenq", "gthenp"]);
    expect(within(everywhere).getByText("Go to Approvals")).toBeTruthy();
    expect(dialog.textContent).not.toMatch(/Approve|Reject|Run /);
    expect(within(dialog).queryByRole("region", { name: "Work item lists" })).toBeNull();
    expect(within(dialog).queryByRole("region", { name: "Work item page" })).toBeNull();

    await user.keyboard("ga");
    expect(screen.getByRole("dialog")).toBeTruthy();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(button);
  });

  it("opens the help from the user menu too, and returns focus to it", async () => {
    const { user } = await renderApp("/");
    const account = await screen.findByRole("button", { name: /^Account and settings/ });
    await user.click(account);
    await user.click(screen.getByRole("button", { name: "Keyboard shortcuts" }));
    const dialog = screen.getByRole("dialog", { name: "Keyboard shortcuts" });
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(account);
  });

  it("lists j, k and Enter on a work item list", async () => {
    serveQueues();
    const { user } = await renderApp("/queues/soc-l2");
    await screen.findByRole("table");
    await user.keyboard("?");
    const lists = within(screen.getByRole("dialog")).getByRole("region", {
      name: "Work item lists",
    });
    expect(
      within(lists)
        .getAllByRole("term")
        .map((term) => term.textContent),
    ).toEqual(["j", "k", "Enter"]);
  });

  it("lists the work item page's own keys while a work item is open", async () => {
    const { user } = await renderApp("/tickets/SEC-INC-48213");
    await user.keyboard("?");
    const page = within(screen.getByRole("dialog")).getByRole("region", {
      name: "Work item page",
    });
    expect(within(page).getByText("Assign to me (asks first)")).toBeTruthy();
    expect(within(page).getByText("Write a comment")).toBeTruthy();
    expect(
      within(page)
        .getAllByRole("term")
        .map((term) => term.textContent),
    ).toEqual(["1–8", "c", "a"]);
  });
});

import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { forgetWindowMemory } from "../ui/windowState";

/**
 * RD-012: the window controls on Home. Only the side windows (Reporting clocks, Latest
 * handover, Recently opened) can be hidden; "Show hidden windows" brings them back, and both
 * are remembered by window id only.
 */
const SIDE = ["Reporting clocks", "Latest handover", "Recently opened"];

async function region(name: string) {
  return screen.findByRole("region", { name });
}

afterEach(() => {
  forgetWindowMemory();
});

describe("Home windows", () => {
  it("are windows with their kit controls; only the side windows can be hidden, never work (ADR 0020 U2)", async () => {
    await renderApp("/");
    for (const name of ["Needs you now", "My queue", ...SIDE]) {
      const window = await region(name);
      expect(window.getAttribute("data-window-id")).toMatch(/^home\.[a-z-]+$/);
      expect(within(window).getByRole("button", { name: `Collapse ${name}` })).toBeTruthy();
      expect(
        within(window).getByRole("button", { name: `Open ${name} over the page` }),
      ).toBeTruthy();
    }
    expect(screen.queryByRole("button", { name: "Hide Needs you now from Home" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Hide My queue from Home" })).toBeNull();
    for (const name of SIDE) {
      expect(screen.getByRole("button", { name: `Hide ${name} from Home` })).toBeTruthy();
    }
    const activeWindowAtStart = await region("My queue");
    expect(activeWindowAtStart.getAttribute("data-active")).toBe("true");
  });

  it("hides a side window, remembers it across reloads, and shows it again after a reload too", async () => {
    const first = await renderApp("/");
    expect(screen.queryByRole("button", { name: "Show hidden windows" })).toBeNull();
    await first.user.click(
      within(await region("Reporting clocks")).getByRole("button", {
        name: "Hide Reporting clocks from Home",
      }),
    );
    expect(screen.queryByRole("region", { name: "Reporting clocks" })).toBeNull();
    const wayBack = screen.getByRole("button", { name: "Show hidden windows" });
    expect(screen.getByText("1 window hidden")).toBeTruthy();
    await waitFor(() => expect(document.activeElement).toBe(wayBack));
    const storedUnderTheWindowIdOnly = window.localStorage.getItem(
      "knots.window.home.reporting-clocks",
    );
    expect(storedUnderTheWindowIdOnly).toBe(JSON.stringify({ collapsed: false, hidden: true }));
    first.unmount();

    const afterReload = await renderApp("/");
    await region("Latest handover");
    expect(screen.queryByRole("region", { name: "Reporting clocks" })).toBeNull();
    await afterReload.user.click(
      within(await region("Latest handover")).getByRole("button", {
        name: "Hide Latest handover from Home",
      }),
    );
    expect(screen.getByText("2 windows hidden")).toBeTruthy();
    await afterReload.user.click(screen.getByRole("button", { name: "Show hidden windows" }));
    expect(await region("Reporting clocks")).toBeTruthy();
    expect(await region("Latest handover")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Show hidden windows" })).toBeNull();
    afterReload.unmount();

    await renderApp("/");
    expect(await region("Reporting clocks")).toBeTruthy();
  });

  it("works when storage throws: hidden for the page only", async () => {
    const original = Object.getOwnPropertyDescriptor(window, "localStorage");
    const broken = {
      getItem: () => {
        throw new Error("blocked");
      },
      setItem: () => {
        throw new Error("blocked");
      },
      removeItem: () => {
        throw new Error("blocked");
      },
    };
    Object.defineProperty(window, "localStorage", { configurable: true, value: broken });
    try {
      const { user } = await renderApp("/");
      await user.click(
        within(await region("Recently opened")).getByRole("button", {
          name: "Hide Recently opened from Home",
        }),
      );
      expect(screen.queryByRole("region", { name: "Recently opened" })).toBeNull();
      await user.click(screen.getByRole("button", { name: "Show hidden windows" }));
      expect(await region("Recently opened")).toBeTruthy();
    } finally {
      if (original !== undefined) Object.defineProperty(window, "localStorage", original);
    }
  });

  it("collapses a window and remembers it", async () => {
    const first = await renderApp("/");
    const queue = await region("My queue");
    await first.user.click(within(queue).getByRole("button", { name: "Collapse My queue" }));
    expect(
      within(queue).getByRole("button", { name: "Expand My queue" }).getAttribute("aria-expanded"),
    ).toBe("false");
    first.unmount();
    await renderApp("/");
    const again = await region("My queue");
    expect(within(again).getByRole("button", { name: "Expand My queue" })).toBeTruthy();
  });
});

describe("Recently opened", () => {
  it("lists what the person opened in this tab, the latest first, ids only", async () => {
    const { router } = await renderApp("/");
    const recent = await region("Recently opened");
    expect(within(recent).getByText("Nothing opened yet in this session.")).toBeTruthy();

    await router.navigate({ to: "/tickets/$ticketId", params: { ticketId: "FW-REQ-31402" } });
    await router.navigate({ to: "/rules/$ruleNumber", params: { ruleNumber: "88" } });
    await router.navigate({ to: "/entities/$entityId", params: { entityId: "user:jmeier" } });
    await router.navigate({ to: "/queues/$queueId", params: { queueId: "soc-l2" } });
    await router.navigate({ to: "/tickets/$ticketId", params: { ticketId: "FW-REQ-31402" } });
    await router.navigate({ to: "/" });

    const list = await screen.findByRole("list", {
      name: "Opened in this session, the latest first",
    });
    const links = within(list).getAllByRole("link");
    expect(links[0]?.textContent).toBe("FW-REQ-31402");
    expect(links[0]?.getAttribute("href")).toBe("/tickets/FW-REQ-31402");
    expect(links.map((link) => link.textContent)).toContain("Rule #88");
    expect(links.map((link) => link.textContent)).toContain("user:jmeier");
    /** A list is not an opened item, and a second visit moves the item up, not twice. */
    const entriesOfTheTwiceVisitedItem = links
      .map((link) => link.textContent)
      .filter((text) => text === "FW-REQ-31402");
    expect(entriesOfTheTwiceVisitedItem).toHaveLength(1);
    expect(links.some((link) => link.textContent === "soc-l2")).toBe(false);
    /** Nothing of it is in browser storage. */
    const stored = Object.keys(window.localStorage).map((key) => window.localStorage.getItem(key));
    const session = Object.keys(window.sessionStorage).map(
      (key) => `${key}=${window.sessionStorage.getItem(key) ?? ""}`,
    );
    expect(stored.join(" ")).not.toContain("FW-REQ-31402");
    expect(session.join(" ")).not.toContain("user:jmeier");
  });
});

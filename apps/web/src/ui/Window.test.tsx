import { act, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { Button } from "./Button";
import { renderUi } from "./test/render";
import { Window } from "./Window";
import { WindowGroup } from "./windowGroup";
import { forgetWindowMemory, useHiddenWindows } from "./windowState";

afterEach(() => {
  vi.restoreAllMocks();
  forgetWindowMemory();
});

function Two() {
  return (
    <main>
      <Window id="test.summary" title="Summary" icon="summary">
        <p>First body</p>
        <Button>Inside summary</Button>
      </Window>
      <Window id="test.context" title="Context" icon="context" note="1 to 8 switch tabs">
        <p>Second body</p>
      </Window>
    </main>
  );
}

const region = (name: string) => screen.getByRole("region", { name });

describe("Window (ADR 0020 U1, U2)", () => {
  it("renders a section labelled by its title, with the icon hidden from screen readers", () => {
    renderUi(<Two />);
    const summary = region("Summary");
    expect(summary.tagName).toBe("SECTION");
    expect(within(summary).getByRole("heading", { level: 2, name: "Summary" })).toBeTruthy();
    for (const svg of summary.querySelectorAll("svg")) {
      expect(svg.getAttribute("aria-hidden")).toBe("true");
    }
    expect(within(region("Context")).getByText("1 to 8 switch tabs")).toBeTruthy();
  });

  it("gives the title heading a stable id when the caller passes titleId", () => {
    renderUi(
      <Window id="ticket.context" title="Context" icon="context" titleId="ticket-context-heading">
        <p>Body</p>
      </Window>,
    );
    const heading = screen.getByRole("heading", { level: 2, name: "Context" });
    expect(heading.id).toBe("ticket-context-heading");
    const section = region("Context");
    expect(section.getAttribute("aria-labelledby")).toBe("ticket-context-heading");
    const headingOthersCanPointAt = document.getElementById("ticket-context-heading");
    expect(headingOthersCanPointAt).toBe(heading);
  });

  it("can be labelled by another element than its title, keeping the controls' names", () => {
    renderUi(
      <Window id="portal.wizard" title="New request" icon="steps" labelledBy="wizard-step">
        <h3 id="wizard-step">Step 2 of 4: Destination</h3>
      </Window>,
    );
    const section = screen.getByRole("region", { name: "Step 2 of 4: Destination" });
    expect(section.tagName).toBe("SECTION");
    expect(screen.queryByRole("region", { name: "New request" })).toBeNull();
    expect(within(section).getByRole("heading", { level: 2, name: "New request" })).toBeTruthy();
    expect(within(section).getByRole("button", { name: "Collapse New request" })).toBeTruthy();
  });

  it("names every control with the window title, and shows collapse and open by default", () => {
    renderUi(<Two />);
    const names = within(region("Summary"))
      .getAllByRole("button")
      .map((button) => button.getAttribute("aria-label") ?? button.textContent);
    expect(names).toEqual(["Collapse Summary", "Open Summary over the page", "Inside summary"]);
  });

  it("does not render the hide control unless the caller allows it", () => {
    renderUi(
      <>
        <Window id="test.plain" title="Plain" icon="list" />
        <Window id="test.side" title="Latest handover" icon="handover" hideable />
        <Window id="test.none" title="Palette" icon="list" controls={[]} />
      </>,
    );
    expect(screen.queryByRole("button", { name: /^Hide Plain/ })).toBeNull();
    expect(screen.getByRole("button", { name: "Hide Latest handover from Home" })).toBeTruthy();
    expect(within(region("Palette")).queryAllByRole("button")).toHaveLength(0);
  });

  it("collapses with Enter and expands with Space (aria-expanded, aria-controls)", async () => {
    const { user } = renderUi(<Two />);
    const collapse = screen.getByRole("button", { name: "Collapse Summary" });
    const body = document.getElementById(collapse.getAttribute("aria-controls") ?? "");
    expect(body?.hidden).toBe(false);
    expect(collapse.getAttribute("aria-expanded")).toBe("true");

    collapse.focus();
    await user.keyboard("{Enter}");
    expect(collapse.getAttribute("aria-expanded")).toBe("false");
    expect(collapse.getAttribute("aria-label")).toBe("Expand Summary");
    expect(body?.hidden).toBe(true);
    const hiddenButStillInTheDom = screen.queryByText("First body");
    expect(hiddenButStillInTheDom).toBeTruthy();

    await user.keyboard(" ");
    expect(collapse.getAttribute("aria-expanded")).toBe("true");
    expect(body?.hidden).toBe(false);
  });

  it("opens over the page with focus on Restore; Escape restores and keeps focus there", async () => {
    const { user } = renderUi(<Two />);
    const open = screen.getByRole("button", { name: "Open Summary over the page" });
    open.focus();
    await user.keyboard("{Enter}");

    const restore = screen.getByRole("button", { name: "Restore Summary" });
    expect(restore).toBe(open);
    expect(restore.getAttribute("aria-pressed")).toBe("true");
    expect(document.activeElement).toBe(restore);
    expect(region("Summary").dataset.maximized).toBe("true");

    await user.tab();
    const anywhereInsideTheWindow = screen.getByRole("button", { name: "Inside summary" });
    expect(document.activeElement).toBe(anywhereInsideTheWindow);
    await user.keyboard("{Escape}");
    expect(region("Summary").dataset.maximized).toBe("false");
    const reopened = screen.getByRole("button", { name: "Open Summary over the page" });
    expect(reopened.getAttribute("aria-pressed")).toBe("false");
    expect(document.activeElement).toBe(reopened);
  });

  it("restores with Space on Restore, and keeps one window open over the page at a time", async () => {
    const { user } = renderUi(<Two />);
    await user.click(screen.getByRole("button", { name: "Open Summary over the page" }));
    await user.click(screen.getByRole("button", { name: "Open Context over the page" }));
    expect(region("Summary").dataset.maximized).toBe("false");
    expect(region("Context").dataset.maximized).toBe("true");

    screen.getByRole("button", { name: "Restore Context" }).focus();
    await user.keyboard(" ");
    expect(region("Context").dataset.maximized).toBe("false");
  });

  it("covers the main area: the measured box of the closest main", async () => {
    const { user } = renderUi(<Two />);
    const main = screen.getByRole("main");
    vi.spyOn(main, "getBoundingClientRect").mockReturnValue(new DOMRect(248, 56, 700, 600));
    await user.click(screen.getByRole("button", { name: "Open Summary over the page" }));
    const style = region("Summary").style;
    expect(style.getPropertyValue("--ui-area-top")).toBe("56px");
    expect(style.getPropertyValue("--ui-area-left")).toBe("248px");
    expect(style.getPropertyValue("--ui-area-width")).toBe("700px");
    expect(style.getPropertyValue("--ui-area-height")).toBe("600px");
  });

  it("expands a collapsed window when it opens over the page", async () => {
    const { user } = renderUi(<Two />);
    await user.click(screen.getByRole("button", { name: "Collapse Summary" }));
    await user.click(screen.getByRole("button", { name: "Open Summary over the page" }));
    expect(screen.getByRole("button", { name: "Collapse Summary" })).toBeTruthy();
    expect(screen.getByText("First body")).toBeTruthy();
  });

  it("makes the focused or last clicked window the one active window", async () => {
    const { user } = renderUi(
      <>
        <Window id="test.a" title="Alpha" icon="list" initiallyActive>
          <p>Alpha body</p>
        </Window>
        <Window id="test.b" title="Beta" icon="list">
          <p>Beta body</p>
        </Window>
      </>,
    );
    const active = () =>
      screen
        .getAllByRole("region")
        .filter((r) => r.dataset.active === "true")
        .map((r) => within(r).getByRole("heading").textContent);
    expect(active()).toEqual(["Alpha"]);

    await user.click(screen.getByText("Beta body"));
    expect(active()).toEqual(["Beta"]);

    act(() => {
      screen.getByRole("button", { name: "Collapse Alpha" }).focus();
    });
    expect(active()).toEqual(["Alpha"]);
    const bar = region("Alpha").firstElementChild;
    expect(bar?.classList.contains("titlebar-active")).toBe(true);
    expect(region("Beta").firstElementChild?.classList.contains("titlebar-active")).toBe(false);
  });

  it("keeps one active window per group: a separate group has its own", async () => {
    const { user } = renderUi(
      <>
        <Window id="test.page" title="Page" icon="list" initiallyActive />
        <WindowGroup>
          <Window id="test.modal" title="Modal" icon="list" initiallyActive />
        </WindowGroup>
      </>,
    );
    expect(region("Page").dataset.active).toBe("true");
    expect(region("Modal").dataset.active).toBe("true");
    await user.click(screen.getByRole("button", { name: "Collapse Modal" }));
    expect(region("Page").dataset.active).toBe("true");
  });

  it("lets Tab reach every control in order", async () => {
    const { user } = renderUi(
      <>
        <Two />
        <Window id="test.side" title="Recently opened" icon="history" hideable />
      </>,
    );
    const reached: string[] = [];
    for (let i = 0; i < 8; i += 1) {
      await user.tab();
      const el = document.activeElement;
      reached.push(el?.getAttribute("aria-label") ?? el?.textContent ?? "");
    }
    expect(reached).toEqual([
      "Collapse Summary",
      "Open Summary over the page",
      "Inside summary",
      "Collapse Context",
      "Open Context over the page",
      "Collapse Recently opened",
      "Open Recently opened over the page",
      "Hide Recently opened from Home",
    ]);
  });
});

function HomeSide({ onHide }: { onHide?: () => void }) {
  const hidden = useHiddenWindows(["test.clocks", "test.recent"]);
  return (
    <>
      <Window
        id="test.clocks"
        title="Reporting clocks"
        icon="clock"
        hideable
        {...(onHide === undefined ? {} : { onHide })}
      >
        <p>Clocks body</p>
      </Window>
      <Window id="test.recent" title="Recently opened" icon="history" hideable />
      <p>Hidden: {hidden.hidden.join(", ")}</p>
      {hidden.hidden.length > 0 ? (
        <Button onClick={hidden.showAll}>Show hidden windows</Button>
      ) : null}
    </>
  );
}

describe("hide and show hidden windows", () => {
  it("hides a hideable window, calls onHide, and brings it back with showAll", async () => {
    const onHide = vi.fn();
    const { user } = renderUi(<HomeSide onHide={onHide} />);
    await user.click(screen.getByRole("button", { name: "Hide Reporting clocks from Home" }));
    expect(screen.queryByRole("region", { name: "Reporting clocks" })).toBeNull();
    expect(onHide).toHaveBeenCalledTimes(1);
    expect(screen.getByText("Hidden: test.clocks")).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "Show hidden windows" }));
    expect(region("Reporting clocks")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Show hidden windows" })).toBeNull();
  });

  it("never hides a window that is not hideable, whatever storage says", () => {
    window.localStorage.setItem("knots.window.test.plain", JSON.stringify({ hidden: true }));
    renderUi(<Window id="test.plain" title="Needs you now" icon="alert" />);
    expect(region("Needs you now")).toBeTruthy();
  });
});

describe("remembered state", () => {
  it("survives a reload, keyed by the window id with only the two flags", async () => {
    const first = renderUi(<HomeSide />);
    await first.user.click(screen.getByRole("button", { name: "Collapse Reporting clocks" }));
    await first.user.click(screen.getByRole("button", { name: "Hide Recently opened from Home" }));
    expect(JSON.parse(window.localStorage.getItem("knots.window.test.clocks") ?? "")).toEqual({
      collapsed: true,
      hidden: false,
    });
    expect(Object.keys(window.localStorage).sort()).toEqual([
      "knots.window.test.clocks",
      "knots.window.test.recent",
    ]);
    first.unmount();
    const reloadKeepingOnlyStorage = forgetWindowMemory;
    reloadKeepingOnlyStorage();

    renderUi(<HomeSide />);
    expect(screen.getByRole("button", { name: "Expand Reporting clocks" })).toBeTruthy();
    expect(screen.queryByRole("region", { name: "Recently opened" })).toBeNull();
  });

  it("forgets nothing it was not told: the defaults are expanded and shown", () => {
    renderUi(<HomeSide />);
    expect(screen.getByRole("button", { name: "Collapse Reporting clocks" })).toBeTruthy();
    expect(region("Recently opened")).toBeTruthy();
    expect(window.localStorage.length).toBe(0);
  });

  it("ignores a malformed stored value", () => {
    window.localStorage.setItem("knots.window.test.clocks", "{not json");
    renderUi(<HomeSide />);
    expect(screen.getByRole("button", { name: "Collapse Reporting clocks" })).toBeTruthy();
  });

  it("stores nothing for an id that is not a plain window id (no record values)", async () => {
    const { user } = renderUi(<Window id="SEC-INC-48213" title="Summary" icon="summary" />);
    await user.click(screen.getByRole("button", { name: "Collapse Summary" }));
    expect(screen.getByRole("button", { name: "Expand Summary" })).toBeTruthy();
    expect(window.localStorage.length).toBe(0);
  });

  it("works when every storage call throws", async () => {
    const blocked = () => {
      throw new DOMException("blocked", "SecurityError");
    };
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(blocked);
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(blocked);
    vi.spyOn(Storage.prototype, "removeItem").mockImplementation(blocked);
    const { user } = renderUi(<HomeSide />);
    await user.click(screen.getByRole("button", { name: "Collapse Reporting clocks" }));
    expect(screen.getByRole("button", { name: "Expand Reporting clocks" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Hide Recently opened from Home" }));
    expect(screen.queryByRole("region", { name: "Recently opened" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Show hidden windows" }));
    expect(region("Recently opened")).toBeTruthy();
  });

  it("works when the storage object itself cannot be reached", async () => {
    vi.spyOn(window, "localStorage", "get").mockImplementation(() => {
      throw new DOMException("blocked", "SecurityError");
    });
    const { user } = renderUi(<HomeSide />);
    await user.click(screen.getByRole("button", { name: "Collapse Reporting clocks" }));
    expect(screen.getByRole("button", { name: "Expand Reporting clocks" })).toBeTruthy();
  });

  it("follows a change made in another tab", () => {
    renderUi(<HomeSide />);
    window.localStorage.setItem("knots.window.test.clocks", JSON.stringify({ collapsed: true }));
    act(() => {
      window.dispatchEvent(new StorageEvent("storage", { key: "knots.window.test.clocks" }));
    });
    expect(screen.getByRole("button", { name: "Expand Reporting clocks" })).toBeTruthy();
  });
});

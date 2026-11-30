import { screen, within } from "@testing-library/react";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";

import { Button, buttonClassName } from "./Button";
import { DataTable } from "./DataTable";
import { Tabs, type TabItem } from "./Tabs";
import { renderUi } from "./test/render";
import { Window } from "./Window";

const TABS: TabItem[] = [
  { id: "overview", label: "Overview", panel: <p>Overview panel</p> },
  { id: "endpoint", label: "Endpoint", count: 1, keyShortcuts: "2", panel: <p>Endpoint panel</p> },
  {
    id: "network",
    label: "Network",
    count: 2,
    panel: (
      <p>
        Network panel <a href="#rule-88">rule #88</a>
      </p>
    ),
  },
];

const selectedTab = () =>
  screen.getAllByRole("tab").find((tab) => tab.getAttribute("aria-selected") === "true");

describe("Tabs", () => {
  it("is a named tab list with one tab stop and one visible panel", () => {
    renderUi(<Tabs label="Context" tabs={TABS} />);
    const list = screen.getByRole("tablist", { name: "Context" });
    const tabs = within(list).getAllByRole("tab");
    expect(tabs.map((tab) => tab.tabIndex)).toEqual([0, -1, -1]);
    expect(screen.getByRole("tab", { name: "Endpoint 1 item" })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "Network 2 items" })).toBeTruthy();
    expect(tabs[1]?.getAttribute("aria-keyshortcuts")).toBe("2");
    const panels = screen.getAllByRole("tabpanel", { hidden: true });
    expect(panels.filter((panel) => !panel.hidden)).toHaveLength(1);
    expect(screen.getByRole("tabpanel", { name: "Overview" })).toBeTruthy();
  });

  it("moves with the arrows, Home and End (selection follows focus), wrapping round", async () => {
    const { user } = renderUi(<Tabs label="Context" tabs={TABS} />);
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole("tab", { name: "Overview" }));
    await user.keyboard("{ArrowRight}");
    expect(selectedTab()?.textContent).toContain("Endpoint");
    expect(document.activeElement).toBe(selectedTab());
    await user.keyboard("{End}");
    expect(selectedTab()?.textContent).toContain("Network");
    await user.keyboard("{ArrowRight}");
    expect(selectedTab()?.textContent).toContain("Overview");
    await user.keyboard("{ArrowLeft}");
    expect(selectedTab()?.textContent).toContain("Network");
    await user.keyboard("{Home}");
    expect(selectedTab()?.textContent).toContain("Overview");
    expect(screen.getByText("Overview panel")).toBeTruthy();
  });

  it("goes from the tab into the panel with Tab, and selects with Enter and Space", async () => {
    const onSelect = vi.fn();
    const { user } = renderUi(
      <Tabs label="Context" tabs={TABS} defaultSelected="network" onSelect={onSelect} />,
    );
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole("tab", { name: "Network 2 items" }));
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole("tabpanel", { name: /Network/ }));
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole("link", { name: "rule #88" }));

    screen.getByRole("tab", { name: "Overview" }).focus();
    await user.keyboard("{Enter}");
    expect(onSelect).toHaveBeenLastCalledWith("overview");
    screen.getByRole("tab", { name: "Endpoint 1 item" }).focus();
    await user.keyboard(" ");
    expect(onSelect).toHaveBeenLastCalledWith("endpoint");
    expect(selectedTab()?.textContent).toContain("Endpoint");
  });

  it("follows a controlled selection", async () => {
    function Controlled() {
      const [tab, setTab] = useState("endpoint");
      return (
        <>
          <Tabs label="Context" tabs={TABS} selected={tab} onSelect={setTab} />
          <p>Selected: {tab}</p>
        </>
      );
    }
    const { user } = renderUi(<Controlled />);
    expect(selectedTab()?.textContent).toContain("Endpoint");
    await user.click(screen.getByRole("tab", { name: "Network 2 items" }));
    expect(screen.getByText("Selected: network")).toBeTruthy();
  });

  it("falls back to the first tab when the selection is not one of the tabs", () => {
    renderUi(<Tabs label="Context" tabs={TABS} selected="gone" />);
    expect(selectedTab()?.textContent).toBe("Overview");
  });

  it("sits flush in a window's well", () => {
    const { container } = renderUi(
      <Window id="test.context" title="Context" icon="context">
        <Tabs label="Context sections" tabs={TABS} inWindow />
      </Window>,
    );
    expect(container.querySelector(".inWindow > .list")).not.toBeNull();
  });
});

describe("DataTable", () => {
  it("is a named region a keyboard can reach, with the label as the caption", async () => {
    const { user } = renderUi(
      <DataTable label="SOC L2 work items">
        <thead>
          <tr>
            <th scope="col">ID</th>
            <th scope="col" data-align="end">
              Items
            </th>
          </tr>
        </thead>
        <tbody>
          <tr data-selected="true">
            <td data-label="ID">SEC-INC-48213</td>
            <td data-align="end">12,400</td>
          </tr>
        </tbody>
      </DataTable>,
    );
    const region = screen.getByRole("region", { name: "SOC L2 work items" });
    expect(region.tabIndex).toBe(0);
    expect(screen.getByRole("table", { name: "SOC L2 work items" })).toBeTruthy();
    await user.tab();
    expect(document.activeElement).toBe(region);
    expect(screen.getByRole("columnheader", { name: "Items" })).toBeTruthy();
  });

  it("can show its caption and stack on narrow screens", () => {
    renderUi(
      <DataTable label="Bronze" showCaption stack density="tight">
        <tbody>
          <tr>
            <td>alerts</td>
          </tr>
        </tbody>
      </DataTable>,
    );
    const region = screen.getByRole("region", { name: "Bronze" });
    expect(region.dataset.stack).toBe("true");
    expect(screen.getByText("Bronze").classList.contains("visually-hidden")).toBe(false);
    expect(screen.getByRole("table").dataset.density).toBe("tight");
  });

  it("passes tableProps to the table after its own attributes, keeping its class", () => {
    renderUi(
      <>
        <p id="sla-note">Sorted by the next SLA deadline.</p>
        <DataTable
          label="SOC L2 work items"
          density="tight"
          tableProps={{
            "aria-describedby": "sla-note",
            "aria-busy": true,
            "data-density": "normal",
            "data-testid": "queue-table",
            className: "callerTable",
          }}
        >
          <tbody>
            <tr>
              <td>SEC-INC-48213</td>
            </tr>
          </tbody>
        </DataTable>
      </>,
    );
    const table = screen.getByRole("table", { name: "SOC L2 work items" });
    expect(table.getAttribute("aria-describedby")).toBe("sla-note");
    expect(table.getAttribute("aria-busy")).toBe("true");
    expect(table.dataset.testid).toBe("queue-table");
    const callerAttributeWins = table.dataset.density;
    expect(callerAttributeWins).toBe("normal");
    const callerClassAdded = table.classList.contains("callerTable");
    const kitClassKept = table.classList.contains("table");
    expect(callerClassAdded).toBe(true);
    expect(kitClassKept).toBe(true);
    const captionStillNamesTheTable = table.querySelector("caption")?.textContent;
    expect(captionStillNamesTheTable).toBe("SOC L2 work items");
  });
});

describe("Button", () => {
  it("is a raised button that works with Enter and Space and never submits by default", async () => {
    const onClick = vi.fn();
    const { user } = renderUi(
      <form onSubmit={(event) => event.preventDefault()}>
        <Button onClick={onClick}>Resolve…</Button>
      </form>,
    );
    const button = screen.getByRole("button", { name: "Resolve…" });
    expect(button.getAttribute("type")).toBe("button");
    expect(button.classList.contains("bevel-button")).toBe(true);
    await user.tab();
    await user.keyboard("{Enter}");
    await user.keyboard(" ");
    expect(onClick).toHaveBeenCalledTimes(2);
  });

  it("shows a toggle with aria-pressed and the primary in green", () => {
    renderUi(
      <>
        <Button pressed>SOC L2 7</Button>
        <Button variant="primary">Move to Eradication</Button>
        <Button variant="primary" disabled>
          Promote to PROD…
        </Button>
      </>,
    );
    expect(screen.getByRole("button", { name: "SOC L2 7" }).getAttribute("aria-pressed")).toBe(
      "true",
    );
    expect(
      screen.getByRole("button", { name: "Move to Eradication" }).classList.contains("primary"),
    ).toBe(true);
    expect(screen.getByRole("button", { name: "Promote to PROD…" }).hasAttribute("disabled")).toBe(
      true,
    );
  });

  it("gives a link the same look", () => {
    expect(buttonClassName("primary", "small", "extra").split(" ")).toEqual([
      "bevel-button",
      "button",
      "primary",
      "small",
      "extra",
    ]);
  });
});

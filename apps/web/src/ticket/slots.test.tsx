import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { I18nProvider } from "../i18n";
import {
  collectTicketExtensions,
  Slot,
  TicketExtensionsProvider,
  TicketSlotRegistryError,
  type TicketSlotProps,
} from "./slots";
import { sections, ticket } from "./test/fixtures";

function Feed({ ticket: current }: TicketSlotProps) {
  return <p>feed for {current.id}</p>;
}

function Broken(): never {
  throw new Error("broken contribution");
}

describe("collectTicketExtensions", () => {
  it("collects slots in order", () => {
    const extensions = collectTicketExtensions({
      "../b/ticketSlots.tsx": {
        ticketSlots: [{ slot: "rail.end", id: "b.late", component: Feed, order: 5 }],
      },
      "../a/ticketSlots.tsx": {
        ticketSlots: [{ slot: "main.afterContext", id: "a.feed", component: Feed }],
      },
    });
    expect(extensions.slots.map((s) => s.id)).toEqual(["a.feed", "b.late"]);
  });

  it.each([
    [{}, /must export/],
    [{ ticketSlots: "x" }, /must be an array/],
    [{ ticketSlots: [{ slot: "nowhere", id: "x", component: Feed }] }, /unknown slot/],
    [{ ticketSlots: [{ slot: "rail.end", id: "", component: Feed }] }, /needs an id/],
    [{ ticketSlots: [{ slot: "rail.end", id: "x", component: 3 }] }, /needs a component/],
    [{ ticketSlots: [{ slot: "rail.end", id: "x", component: Feed, order: "1" }] }, /order/],
  ])("rejects a malformed module %#", (module, message) => {
    expect(() => collectTicketExtensions({ "../x/ticketSlots.tsx": module })).toThrow(message);
  });

  it("rejects duplicate ids", () => {
    const slot = { slot: "rail.end", id: "same", component: Feed };
    expect(() =>
      collectTicketExtensions({
        "../a/ticketSlots.tsx": { ticketSlots: [slot] },
        "../b/ticketSlots.tsx": { ticketSlots: [slot] },
      }),
    ).toThrow(TicketSlotRegistryError);
  });

  it("finds no contributions in this checkout yet", async () => {
    const { ticketSlotModules } = await import("./slots");
    for (const path of Object.keys(ticketSlotModules)) {
      expect(path).toMatch(/^\.\.\/[a-z][a-z0-9-]*\/ticketSlots\.tsx$/);
    }
  });
});

function renderSlot(
  contributions: Parameters<typeof collectTicketExtensions>[0],
  children = <p>built in</p>,
) {
  render(
    <I18nProvider>
      <TicketExtensionsProvider extensions={collectTicketExtensions(contributions)}>
        <Slot name="rail.reporting" ticket={ticket} sections={sections} failed={<p>failed</p>}>
          {children}
        </Slot>
      </TicketExtensionsProvider>
    </I18nProvider>,
  );
}

/** React and jsdom report the caught error; this keeps the test output clean. */
function withCaughtErrorReportsSilenced(run: () => void): void {
  const original = console.error;
  const silence = (event: ErrorEvent) => event.preventDefault();
  console.error = () => undefined;
  window.addEventListener("error", silence);
  try {
    run();
  } finally {
    console.error = original;
    window.removeEventListener("error", silence);
  }
}

describe("Slot", () => {
  it("shows the built-in content next to contributions", () => {
    renderSlot({
      "../a/ticketSlots.tsx": {
        ticketSlots: [{ slot: "rail.reporting", id: "a", component: Feed }],
      },
    });
    expect(screen.getByText("built in")).toBeTruthy();
    expect(screen.getByText("feed for SEC-INC-48213")).toBeTruthy();
  });

  it("hides the built-in content when a contribution replaces it", () => {
    renderSlot({
      "../a/ticketSlots.tsx": {
        ticketSlots: [{ slot: "rail.reporting", id: "a", component: Feed, replacesDefault: true }],
      },
    });
    expect(screen.queryByText("built in")).toBeNull();
    expect(screen.getByText("feed for SEC-INC-48213")).toBeTruthy();
  });

  it("contains a contribution that throws", () => {
    withCaughtErrorReportsSilenced(() =>
      renderSlot({
        "../a/ticketSlots.tsx": {
          ticketSlots: [
            { slot: "rail.reporting", id: "broken", component: Broken },
            { slot: "rail.reporting", id: "ok", component: Feed },
          ],
        },
      }),
    );
    expect(screen.getByText("failed")).toBeTruthy();
    expect(screen.getByText("built in")).toBeTruthy();
    expect(screen.getByText("feed for SEC-INC-48213")).toBeTruthy();
  });
});

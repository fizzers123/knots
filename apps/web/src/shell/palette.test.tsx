import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { findPalette, PaletteSlotError, type PaletteSlotProps } from "./palette";
import { renderApp } from "./test/render";

/**
 * The command palette slot (RD-003 for RD-010): a feature fills it with
 * `src/<feature>/palette.tsx`; then the top bar's search field and Ctrl K / ⌘K open it,
 * and focus returns where it was. Without one, Ctrl K focuses the search field as before.
 *
 * A stand-in for RD-010's palette: a dialog that closes itself. Test-only words.
 */
function FakePalette({ onClose }: PaletteSlotProps) {
  return (
    <div role="dialog" aria-label="Palette">
      <button type="button" onClick={onClose}>
        Close
      </button>
    </div>
  );
}

describe("findPalette", () => {
  it("finds none, or exactly one feature's palette", () => {
    expect(findPalette({})).toBeUndefined();
    expect(findPalette({ "../palette/palette.tsx": { palette: FakePalette } })).toBe(FakePalette);
  });

  it("refuses a module without a palette, and two palettes", () => {
    expect(() => findPalette({ "../x/palette.tsx": {} })).toThrow(PaletteSlotError);
    expect(() =>
      findPalette({
        "../a/palette.tsx": { palette: FakePalette },
        "../b/palette.tsx": { palette: FakePalette },
      }),
    ).toThrow(PaletteSlotError);
  });

  it("holds RD-010's palette in this app, and only it", async () => {
    const { featurePaletteModules } = await import("./palette");
    const { CommandPalette } = await import("../palette/CommandPalette");
    expect(Object.keys(featurePaletteModules)).toEqual(["../palette/palette.tsx"]);
    expect(findPalette(featurePaletteModules)).toBe(CommandPalette);
  });
});

describe("with a palette in the slot", () => {
  it("opens it from the top bar's field and returns focus there", async () => {
    const { user } = await renderApp("/", { palette: FakePalette });
    const banner = screen.getByRole("banner");
    const searchFieldReplacedByThePalettes = within(banner).queryByRole("search");
    expect(searchFieldReplacedByThePalettes).toBeNull();
    const field = within(banner).getByRole("button", { name: "Search or jump to" });
    expect(field.getAttribute("aria-keyshortcuts")).toBe("Control+K Meta+K");
    await user.click(field);
    const dialog = screen.getByRole("dialog", { name: "Palette" });
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(field);
  });

  it("opens it with Ctrl K and with ⌘K from anywhere", async () => {
    const { user } = await renderApp("/", { palette: FakePalette });
    screen.getByRole("main").focus();
    await user.keyboard("{Control>}k{/Control}");
    expect(screen.getByRole("dialog", { name: "Palette" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Close" }));
    expect(document.activeElement).toBe(screen.getByRole("main"));
    await user.keyboard("{Meta>}k{/Meta}");
    expect(screen.getByRole("dialog", { name: "Palette" })).toBeTruthy();
  });
  it("opens it with / outside fields, as Ctrl K does, and focus returns; never with Ctrl, Alt or Meta held", async () => {
    const { user } = await renderApp("/", { palette: FakePalette });
    screen.getByRole("main").focus();
    await user.keyboard("/");
    expect(screen.getByRole("dialog", { name: "Palette" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Close" }));
    expect(document.activeElement).toBe(screen.getByRole("main"));
    await user.keyboard("{Control>}/{/Control}{Alt>}/{/Alt}{Meta>}/{/Meta}");
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("leaves / to an input: typing it there does not open the palette", async () => {
    const { user } = await renderApp("/", { palette: FakePalette });
    const field = document.createElement("input");
    field.setAttribute("aria-label", "Test field");
    screen.getByRole("main").append(field);
    field.focus();
    await user.keyboard("a/b");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(field.value).toBe("a/b");
    field.remove();
  });
});

describe("without a palette", () => {
  it("lets Ctrl K focus the search field, as before", async () => {
    const { user } = await renderApp("/");
    await user.keyboard("{Control>}k{/Control}");
    expect(document.activeElement).toBe(
      screen.getByRole("combobox", { name: "Search work items, devices, users and more" }),
    );
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

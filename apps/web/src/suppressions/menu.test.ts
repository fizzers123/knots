// @vitest-environment node -- the menu entries are pure functions, no DOM
import { describe, expect, it } from "vitest";

import { suppressionsMenuLinks, type SuppressionsMenuAction } from "./menu";

/** FT-092: the sidebar entries of the signal and suppression pages, deny by default. */
const ids = (granted: readonly SuppressionsMenuAction[]) =>
  suppressionsMenuLinks((action) => granted.includes(action)).map((link) => [link.id, link.to]);

describe("the signal and suppression entries", () => {
  it("are offered only for the actions the policy grants", () => {
    expect(ids([])).toEqual([]);
    expect(ids(["signal.read"])).toEqual([["signals", "/signals"]]);
    expect(ids(["suppression.read"])).toEqual([["suppressions", "/suppressions"]]);
    expect(ids(["suppression.read", "signal.read"])).toEqual([
      ["signals", "/signals"],
      ["suppressions", "/suppressions"],
    ]);
  });

  it("use labels of the catalog", () => {
    const links = suppressionsMenuLinks(() => true);
    expect(links.map((link) => link.labelKey)).toEqual([
      "suppressions.nav.signals",
      "suppressions.nav.suppressions",
    ]);
  });
});

import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { appCatalogs, type Catalogs } from "../i18n";
import { renderApp } from "../shell/test/render";
import { RULE_88, serveGraph } from "./test/graph";

/** NFR-14: the drawer renders only catalog text or API data. */
const marked: Catalogs = (() => {
  const base = appCatalogs();
  return {
    ...base,
    en: Object.fromEntries(Object.entries(base.en).map(([key, text]) => [key, `⟦${text}⟧`])),
  };
})();

describe("entity drawer strings", () => {
  it("come from the catalog", async () => {
    serveGraph();
    await renderApp(
      `/entities/${encodeURIComponent(RULE_88)}?entityTrail=%5B%22user%3Arhuber%22%5D`,
      {
        catalogs: marked,
      },
    );
    const main = screen.getByRole("main");
    await within(main).findByRole("link", { name: "M. Steiner" });
    await within(main).findByRole("link", { name: "Office-Clients" });
    await within(main).findByText("FortiGate");

    const offenders: string[] = [];
    const walker = document.createTreeWalker(main, NodeFilter.SHOW_TEXT);
    /** API data in the demo graph (names, ids, attributes, reason, comment) and Intl dates. */
    const api =
      /^(Rule #88.*|M\. Steiner|R\. Huber|Office-Clients|Srv-Finance|FortiGate|FW-REQ-31402|Network Security|firewall_rule:fw-zh-01-88|hits90d|service|SMB|18,233|Finance staff.*|Dec 31, 2026)$/;
    for (let node = walker.nextNode(); node !== null; node = walker.nextNode()) {
      const text = node.textContent?.trim() ?? "";
      if (text !== "" && !text.includes("⟦") && !api.test(text)) offenders.push(text);
    }
    for (const element of main.querySelectorAll("[aria-label]")) {
      const value = element.getAttribute("aria-label") ?? "";
      if (!value.includes("⟦")) offenders.push(`aria-label=${value}`);
    }
    expect(offenders).toEqual([]);
  });
});

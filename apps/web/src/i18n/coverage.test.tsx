import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { appCatalogs } from "./registry";
import type { Catalogs } from "./types";

/** NFR-14: every UI string goes through the catalog. */
const sources = import.meta.glob<string>(["../**/*.tsx", "!../**/*.test.tsx", "!../**/test/**"], {
  query: "?raw",
  import: "default",
  eager: true,
});

describe("static scan of all components", () => {
  it("finds the component sources", () => {
    expect(Object.keys(sources)).toContain("../shell/Layout.tsx");
  });

  it("has no literal text in accessible-name attributes", () => {
    const literal = /\b(aria-label|placeholder|title|alt)="[^"]*[A-Za-z][^"]*"/g;
    for (const [file, source] of Object.entries(sources)) {
      expect(source.match(literal), file).toBeNull();
    }
  });

  it("has no literal text between JSX tags", () => {
    /** Text between a tag and the next tag; code-like runs (generics) are excluded. */
    const jsxText =
      /<[A-Za-z][\w.]*(?:\s[^<>]*)?>\s*([^\s<>{}();=][^<>{}();=]*[A-Za-z][^<>{}();=]*)</g;
    for (const [file, source] of Object.entries(sources)) {
      const code = source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
      const found = [...code.matchAll(jsxText)].map((match) => match[1]);
      expect(found, file).toEqual([]);
    }
  });
});

describe("runtime check of the shell", () => {
  it("renders only catalog text (marked) or API data", async () => {
    const base = appCatalogs();
    const marked: Catalogs = {
      ...base,
      en: Object.fromEntries(Object.entries(base.en).map(([key, text]) => [key, `⟦${text}⟧`])),
    };
    await renderApp("/", { catalogs: marked });
    const nav = await screen.findByRole("navigation");
    await within(nav).findByRole("link", { name: /SOC L2/ });

    /**
     * API data of the fixtures: the signed-in person, the queue and the home page's next
     * work item by SLA.
     */
    const apiData = new Set([
      "R. Keller",
      "SOC L2",
      "7",
      "SEC-INC-48213",
      "Malware contained on LAPTOP-ZH-0412",
    ]);
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    const offenders: string[] = [];
    for (let node = walker.nextNode(); node !== null; node = walker.nextNode()) {
      const text = node.textContent?.trim() ?? "";
      if (text !== "" && !text.includes("⟦") && !apiData.has(text)) offenders.push(text);
    }
    for (const element of document.body.querySelectorAll("[aria-label],[placeholder],[title]")) {
      for (const name of ["aria-label", "placeholder", "title"]) {
        const value = element.getAttribute(name);
        if (value !== null && !value.includes("⟦")) offenders.push(`${name}=${value}`);
      }
    }
    expect(offenders).toEqual([]);
  });
});

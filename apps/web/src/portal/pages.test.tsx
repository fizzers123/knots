import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { appCatalogs, type Catalogs } from "../i18n";
import { renderApp } from "../shell/test/render";
import { serveMe } from "./test/helpers";

const PAGES = [
  ["/portal", "Staff portal"],
  ["/portal/report", "Report a security issue"],
  ["/portal/report?category=phishing_mail", "Report a security issue"],
  ["/portal/access", "Request access"],
  ["/portal/firewall", "Request a firewall rule"],
  ["/portal/requests", "My requests"],
  ["/portal/requests/SEC-RPT-50120", "Phishing mail reported by J. Meier"],
] as const;

/** The contract's fixture feed entry: the detail page waits for it, so the feed is scanned too. */
const FEED_FIXTURE = "R. Keller ran Reset password and revoke sessions via Identity";
/** Values that come from the API (the contract's demo fixtures) or are numbers. */
const API_TEXT = new RegExp(
  `^(Phishing mail reported by J\\. Meier|SEC-RPT-50120|${FEED_FIXTURE}|[0-9]+|.*2026.*)$`,
);

function marked(): Catalogs {
  const base = appCatalogs();
  return {
    ...base,
    en: Object.fromEntries(Object.entries(base.en).map(([key, text]) => [key, `⟦${text}⟧`])),
  };
}

describe("portal pages", { timeout: 20_000 }, () => {
  it.each(PAGES)("%s has one h1, ordered headings and labelled controls", async (path, h1) => {
    serveMe();
    await renderApp(path);
    const main = screen.getByRole("main");
    await within(main).findByRole("heading", { level: 1, name: h1 });
    expect(within(main).getAllByRole("heading", { level: 1 })).toHaveLength(1);
    let previous = 1;
    for (const heading of main.querySelectorAll("h1, h2, h3, h4")) {
      const level = Number(heading.tagName.slice(1));
      expect(level - previous, heading.textContent ?? "").toBeLessThanOrEqual(1);
      previous = level;
    }
    for (const control of main.querySelectorAll("input, select, textarea")) {
      const id = control.getAttribute("id");
      expect(id, control.outerHTML).not.toBeNull();
      expect(main.querySelector(`label[for="${id ?? ""}"]`), control.outerHTML).not.toBeNull();
    }
    const ids = [...document.querySelectorAll("[id]")].map((element) => element.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const element of main.querySelectorAll("[aria-describedby]")) {
      for (const ref of (element.getAttribute("aria-describedby") ?? "").split(" ")) {
        expect(document.getElementById(ref), ref).not.toBeNull();
      }
    }
  });

  it.each(PAGES)("%s renders only catalog text or API data", async (path) => {
    serveMe();
    await renderApp(path, { catalogs: marked() });
    const main = screen.getByRole("main");
    await within(main).findByRole("heading", { level: 1 });
    await within(main).findAllByText(/⟦/);
    const isRequestDetailPage = path.startsWith("/portal/requests/");
    if (isRequestDetailPage) await within(main).findByText(FEED_FIXTURE);
    const offenders: string[] = [];
    const walker = document.createTreeWalker(main, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node !== null; node = walker.nextNode()) {
      const text = node.textContent?.trim() ?? "";
      if (text !== "" && !text.includes("⟦") && !API_TEXT.test(text)) offenders.push(text);
    }
    expect(offenders).toEqual([]);
  });

  it("links the phishing preset, the three forms and My requests from the start page", async () => {
    serveMe();
    await renderApp("/portal");
    const main = within(screen.getByRole("main"));
    const links = (await main.findAllByRole("link")).map((link) => [
      link.textContent,
      link.getAttribute("href"),
    ]);
    expect(links).toEqual([
      ["Report a phishing mail", "/portal/report?category=phishing_mail"],
      ["Report a security issue", "/portal/report"],
      ["Request access", "/portal/access"],
      ["Request a firewall rule", "/portal/firewall"],
      ["My requests", "/portal/requests"],
    ]);
  });
});

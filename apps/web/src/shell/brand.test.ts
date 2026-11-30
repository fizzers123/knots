// @vitest-environment node -- reads index.html, the catalog, the login theme and the docs from disk
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

import { describe, expect, it } from "vitest";

import { appCatalogs } from "../i18n";
import { LOCALES } from "../i18n/types";
import { PENDING_FEATURE_KEYS, visibleOldNames } from "./test/brandName";

/**
 * KN-010 acceptance: the product is KNOTS everywhere a person reads it. No visible
 * "VibeSOAR" in index.html, the i18n catalog, the Keycloak login theme or the docs.
 * The built app is scanned in dist.test.ts with the same matcher.
 */
const WEB = resolve(import.meta.dirname, "../..");
const REPO = resolve(WEB, "../..");
const LOGIN_THEME = join(REPO, "infra/keycloak/themes/knots");

/** Docs that use the product name: KN-010's, and the root docs every agent reads (OS-010). */
const DOCS = [
  "README.md",
  "CLAUDE.md",
  "CONTRIBUTING.md",
  "docs/demo-script.md",
  "docs/runbook.md",
  "apps/web/README.md",
];

function textFiles(dir: string): [string, string][] {
  return readdirSync(dir, { recursive: true, encoding: "utf8" })
    .filter((file) => /\.(ftl|properties|css|svg|html|json|md)$/.test(file))
    .map((file) => [file.replaceAll("\\", "/"), readFileSync(join(dir, file), "utf8")]);
}

describe("the old product name", () => {
  it("is found by the matcher in every spelling, but not in internal identifiers", () => {
    const text =
      "VibeSOAR, Vibe SOAR, vibe-soar and VIBESOAR. Kept: vibesoar_api, @vibesoar/web, " +
      "/realms/vibesoar/, VIBESOAR_DATABASE_URL, VIBESOAR_BACKLOG.md";
    expect(visibleOldNames("t", text)).toHaveLength(4);
  });

  it("is not in index.html", () => {
    expect(visibleOldNames("index.html", readFileSync(join(WEB, "index.html"), "utf8"))).toEqual(
      [],
    );
  });

  it("is not in any catalog entry (except the listed feature keys still to rename)", () => {
    const catalogs = appCatalogs();
    const found = LOCALES.flatMap((locale) =>
      Object.entries(catalogs[locale])
        .filter(([key]) => !PENDING_FEATURE_KEYS.includes(key))
        .flatMap(([key, text]) => visibleOldNames(`${locale} ${key}`, text)),
    );
    expect(found).toEqual([]);
  });

  it("lists only feature keys, never shell or core keys, as still to rename", () => {
    for (const key of PENDING_FEATURE_KEYS) {
      expect(key).toMatch(/^(activity|actions|compliance)\./);
    }
  });

  it("is not on the Keycloak login theme", () => {
    const files = textFiles(LOGIN_THEME);
    expect(files.length).toBeGreaterThan(0);
    expect(files.flatMap(([file, text]) => visibleOldNames(file, text))).toEqual([]);
  });

  it.each(DOCS)("is not in %s", (doc) => {
    expect(visibleOldNames(doc, readFileSync(join(REPO, doc), "utf8"))).toEqual([]);
  });
});

describe("the KNOTS brand", () => {
  it("names the app KNOTS with its tagline", () => {
    const { en } = appCatalogs();
    expect(en["app.name"]).toBe("KNOTS");
    expect(en["app.tagline"]).toBe("One platform. Every security process. Connected.");
  });

  it("titles the page KNOTS and uses the KNOTS favicon from the app's own origin", () => {
    const html = readFileSync(join(WEB, "index.html"), "utf8");
    expect(html).toContain("<title>KNOTS</title>");
    const icon = /<link rel="icon" type="image\/svg\+xml" href="([^"]+)"/.exec(html)?.[1];
    expect(icon).toBe("/brand/favicon.svg");
    expect(existsSync(join(WEB, "public", icon ?? ""))).toBe(true);
  });

  it("bundles the login theme's logo, favicon and fonts locally, with no external reference", () => {
    for (const [file, text] of textFiles(LOGIN_THEME)) {
      expect(
        text.match(/\b(?:https?:)?\/\/(?!www\.w3\.org\/2000\/svg)[^\s"')]+/g),
        file,
      ).toBeNull();
      expect(text, file).not.toMatch(/@import/);
      if (text.includes("@font-face")) {
        /** RD-013: @font-face only for the fonts bundled in the theme, as relative woff2 files. */
        const sources = [...text.matchAll(/url\(\s*["']?([^"')]+)["']?\s*\)/g)].map(
          (m) => m[1] ?? "",
        );
        expect(sources.length, file).toBeGreaterThan(0);
        for (const src of sources) {
          expect(src, file).toMatch(/^\.\.\/fonts\/[\w-]+\/[\w-]+\.woff2$/);
          expect(existsSync(join(dirname(join(LOGIN_THEME, file)), src)), src).toBe(true);
        }
      }
    }
    for (const asset of ["img/knots-logo.svg", "img/favicon.svg"]) {
      expect(existsSync(join(LOGIN_THEME, "login/resources", asset)), asset).toBe(true);
    }
  });
});

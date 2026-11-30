// @vitest-environment node -- builds the production bundle with Vite and scans it on disk
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { build } from "vite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { appCatalogs } from "../i18n";
import { PENDING_FEATURE_KEYS, visibleOldNames } from "./test/brandName";

/**
 * Acceptance: no request to an external host when loading the app (NFR-01), a strict
 * CSP without inline scripts (NFR-11) and no visible old product name (KN-010). Builds
 * the production bundle into a temporary folder and scans every emitted file.
 */
const ROOT = resolve(import.meta.dirname, "../..");
const STRICT_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; font-src 'self'; " +
  "connect-src 'self'; manifest-src 'self'; worker-src 'none'; object-src 'none'; " +
  "frame-src 'self'; base-uri 'none'; form-action 'self'";

/** XML namespaces used by React DOM and the SVG favicon. */
const XML_NAMESPACES =
  /^http:\/\/www\.w3\.org\/(2000\/svg|1999\/xlink|1999\/xhtml|1998\/Math\/MathML|XML\/1998\/namespace|2000\/xmlns\/?)$/;
/** Text of React's minified error messages. */
const REACT_ERROR_MESSAGE_LINKS = [
  /^https:\/\/react\.dev\/errors\/$/,
  /^https:\/\/reactjs\.org\/docs\/error-decoder\.html\?invariant=$/,
];
/** `$schema` identifiers in zod's JSON Schema export. */
const ZOD_JSON_SCHEMA_IDS =
  /^https?:\/\/json-schema\.org\/(draft\/2020-12\/schema|draft-07\/schema#|draft-04\/schema#)$/;
/** TanStack Router's origin fallback for a page without an origin (parsing only). */
const TANSTACK_ROUTER_ORIGIN_FALLBACK = /^http:\/\/localhost$/;
/** zod's IPv6 check parses `http://[<address>]` with the URL constructor. */
const ZOD_IPV6_CHECK = /^http:\/\/\[\$\{\w+\}\]$/;

/**
 * Absolute URLs that appear in bundled code as identifiers, never as requests. Each
 * entry was checked in the bundle; anything new fails the test until reviewed.
 */
const NON_REQUEST_URLS = [
  XML_NAMESPACES,
  ...REACT_ERROR_MESSAGE_LINKS,
  ZOD_JSON_SCHEMA_IDS,
  TANSTACK_ROUTER_ORIGIN_FALLBACK,
  ZOD_IPV6_CHECK,
];

/** Protocol-relative references in markup or CSS (//cdn.example/x). */
const PROTOCOL_RELATIVE_REFERENCE =
  /(?:src|href|action)\s*=\s*["']\/\/[^"']+|url\(\s*["']?\/\/[^)"']+/g;

/** The text of an emitted file, or nothing for a directory (reading one throws). */
function textOfFile(path: string): string[] {
  try {
    return [readFileSync(path, "utf8")];
  } catch {
    return [];
  }
}

function externalReferences(contents: Readonly<Record<string, string>>): string[] {
  const offenders: string[] = [];
  for (const [file, text] of Object.entries(contents)) {
    for (const [url = ""] of text.matchAll(/\b(?:https?|wss?|ftp):\/\/[^\s"'`)<>\\]*/g)) {
      if (!NON_REQUEST_URLS.some((allowed) => allowed.test(url))) offenders.push(`${file}: ${url}`);
    }
    for (const [ref = ""] of text.matchAll(PROTOCOL_RELATIVE_REFERENCE)) {
      offenders.push(`${file}: ${ref}`);
    }
  }
  return offenders;
}

let outDir = "";
let files: Record<string, string> = {};

beforeAll(async () => {
  outDir = mkdtempSync(join(tmpdir(), "vibesoar-web-dist-"));
  /** Vitest sets NODE_ENV=test, which would make import.meta.env.DEV true in the build. */
  const nodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = "production";
  await build({
    root: ROOT,
    configFile: join(ROOT, "vite.config.ts"),
    logLevel: "silent",
    mode: "production",
    build: { outDir, emptyOutDir: true },
  }).finally(() => {
    process.env.NODE_ENV = nodeEnv;
  });
  files = Object.fromEntries(
    readdirSync(outDir, { recursive: true, encoding: "utf8" })
      .filter((file) => /\.(html|js|css|svg|json|txt|map)$/.test(file) || !file.includes("."))
      .flatMap((file) =>
        textOfFile(join(outDir, file)).map((text): [string, string] => [
          file.replaceAll("\\", "/"),
          text,
        ]),
      ),
  );
}, 120_000);

afterAll(() => {
  if (outDir !== "") rmSync(outDir, { recursive: true, force: true });
});

describe("production bundle", () => {
  it("emits the app, its CSS and the bundled font files", () => {
    const names = readdirSync(outDir, { recursive: true, encoding: "utf8" });
    expect(Object.keys(files)).toContain("index.html");
    expect(names.some((n) => /^assets\/.+\.js$/.test(n))).toBe(true);
    expect(names.some((n) => /^assets\/.+\.css$/.test(n))).toBe(true);
    for (const font of ["atkinson-hyperlegible-next", "chivo", "chivo-mono", "inter"]) {
      const file = new RegExp(`^assets/${font}-latin-wght-normal-[\\w-]+\\.woff2$`);
      expect(
        names.some((n) => file.test(n)),
        font,
      ).toBe(true);
    }
  });

  it("contains no absolute URL to another host", () => {
    expect(externalReferences(files)).toEqual([]);
  });

  it("flags external references (the scan is not vacuous)", () => {
    expect(
      externalReferences({
        "a.js": 'fetch("https://cdn.example/x.js");new WebSocket("wss://t.example")',
        "b.css": "@font-face{src:url(//fonts.example/inter.woff2)}",
        "c.html": '<script src="//cdn.example/app.js"></script>',
        "d.js": 'const ns="http://www.w3.org/2000/svg"',
      }),
    ).toEqual([
      "a.js: https://cdn.example/x.js",
      "a.js: wss://t.example",
      "b.css: url(//fonts.example/inter.woff2",
      'c.html: src="//cdn.example/app.js',
    ]);
  });

  it("references fonts and assets only by same-origin paths", () => {
    const css = Object.entries(files).filter(([file]) => file.endsWith(".css"));
    expect(css.length).toBeGreaterThan(0);
    for (const [file, text] of css) {
      for (const [, url = ""] of text.matchAll(/url\(\s*["']?([^"')]+)/g)) {
        expect(url, file).toMatch(/^\/assets\//);
      }
      expect(text, file).not.toMatch(/@import/);
    }
    expect(Object.values(files).join("\n")).not.toMatch(/data:(font|image|application)\//);
  });

  it("serves index.html with the strict CSP and no inline script or style", () => {
    const html = files["index.html"] ?? "";
    const csp = /http-equiv="Content-Security-Policy"\s+content="([^"]*)"/.exec(html)?.[1];
    expect(csp).toBe(STRICT_CSP);
    expect(csp).not.toMatch(/unsafe-inline|unsafe-eval|\*|https?:|data:/);
    for (const [, attrs = "", body = ""] of html.matchAll(
      /<script\b([^>]*)>([\s\S]*?)<\/script>/g,
    )) {
      expect(attrs).toMatch(/\bsrc="\/assets\//);
      expect(body.trim()).toBe("");
    }
    expect(html).not.toMatch(/<style\b|\sstyle=|\son[a-z]+=/i);
  });

  it("leaves MSW and the demo fixtures out of production", () => {
    const all = Object.entries(files);
    expect(all.filter(([file]) => file.includes("mockServiceWorker"))).toEqual([]);
    for (const [file, text] of all) {
      expect(text.includes("mockServiceWorker"), file).toBe(false);
      expect(text.includes("SEC-INC-48213"), file).toBe(false);
    }
  });

  it("shows the product name KNOTS and never the old name (KN-010)", () => {
    expect(files["index.html"]).toContain("<title>KNOTS</title>");
    expect(Object.keys(files)).toContain("brand/favicon.svg");
    const { en } = appCatalogs();
    const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    /**
     * Feature messages outside KN-010 that still say the old name are tolerated only as
     * the exact `"key":"text"` entry of the bundled catalog, nowhere else.
     */
    const pending = PENDING_FEATURE_KEYS.flatMap((key) => {
      const message = en[key];
      return message === undefined
        ? []
        : [new RegExp(`"${escape(key)}":(["'\`])${escape(message)}\\1`, "g")];
    });
    /**
     * Field descriptions of the generated zod schemas (`.describe(...)`, from the
     * contracts) document the API and are never rendered.
     */
    const schemaDocs = /\.describe\((["'`])(?:(?!\1)[^\\]|\\.)*\1\)/g;
    const found = Object.entries(files).flatMap(([file, text]) =>
      visibleOldNames(
        file,
        pending.reduce((rest, entry) => rest.replace(entry, ""), text).replace(schemaDocs, ""),
      ),
    );
    expect(found).toEqual([]);
  });

  it("uses neither eval nor new Function in its own code paths", () => {
    for (const [file, text] of Object.entries(files).filter(([f]) => f.endsWith(".js"))) {
      expect(text.match(/\beval\(|new Function\(/g), file).toBeNull();
    }
  });
});

import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import * as classes from "./classes";

/**
 * Offline accessibility checks on the design tokens (stand-in for Lighthouse's
 * colour-contrast audit) plus rules for how CSS uses them.
 *
 * The CSS is read from disk: Vitest replaces imported CSS (even ?raw) with an empty string.
 */
const SRC = resolve(import.meta.dirname, "..");
const cssSources: Record<string, string> = Object.fromEntries(
  readdirSync(SRC, { recursive: true, encoding: "utf8" })
    .filter((file) => file.endsWith(".css"))
    .map((file) => [`../${file.replaceAll("\\", "/")}`, readFileSync(`${SRC}/${file}`, "utf8")]),
);
const baseCss = cssSources["../styles/base.css"] ?? "";
const tokensCss = cssSources["../styles/tokens.css"] ?? "";

function block(css: string, selector: string): string {
  const start = css.indexOf(`${selector} {`);
  if (start < 0) throw new Error(`No block ${selector}`);
  const open = css.indexOf("{", start);
  return css.slice(open + 1, css.indexOf("}", open));
}

function colorTokens(body: string): Record<string, string> {
  return Object.fromEntries(
    [...body.matchAll(/(--color-[\w-]+):\s*(#[0-9a-f]{6})\s*;/gi)].map((m) => [m[1], m[2]]),
  );
}

const light = colorTokens(block(tokensCss, ":root"));
const dark = colorTokens(block(tokensCss, ':root[data-theme="dark"]'));
const systemDark = colorTokens(block(tokensCss, ':root:not([data-theme="light"])'));

function luminance(hex: string): number {
  const channels = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
  const [r = 0, g = 0, b = 0] = channels.map((c) =>
    c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4,
  );
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

const TEXT = 4.5;
const UI = 3;
const WORKSTATION_SURFACES = ["--color-chassis", "--color-face", "--color-well", "--color-raised"];
const STATUS_COLOURS = [
  "--color-severity-critical",
  "--color-severity-high",
  "--color-severity-medium",
  "--color-severity-low",
  "--color-layer-bronze",
  "--color-layer-silver",
  "--color-layer-gold",
  "--color-classification-internal",
  "--color-classification-confidential",
  "--color-classification-cid",
];
/** The KNOTS brand panel (mark, nodes, name and tagline on Deep green). */
const BRAND_PANEL_PAIRS: [string, string, number][] = [
  ["--color-brand-text", "--color-brand-surface", TEXT],
  ["--color-brand-tagline", "--color-brand-surface", TEXT],
  ["--color-brand-mark", "--color-brand-surface", UI],
  ["--color-brand-node", "--color-brand-surface", UI],
];
/**
 * Workstation (docs/history/redesign/REDESIGN_BACKLOG.md section 3.1): text, muted and links on the chassis,
 * the window face, the well and raised panels.
 */
const WORKSTATION_PAIRS = WORKSTATION_SURFACES.flatMap((bg): [string, string, number][] => [
  ["--color-text", bg, TEXT],
  ["--color-text-muted", bg, TEXT],
  ["--color-accent", bg, TEXT],
  ["--color-focus", bg, UI],
]);
/** Title bar inks, and the focus ring of a control sitting on the green bar. */
const TITLE_BAR_PAIRS: [string, string, number][] = [
  ["--color-on-titlebar-active", "--color-titlebar-active", TEXT],
  ["--color-on-titlebar-inactive", "--color-titlebar-inactive", TEXT],
  ["--color-focus-on-titlebar-active", "--color-titlebar-active", UI],
  ["--color-focus", "--color-titlebar-inactive", UI],
];
/** Status, layer and classification colours on the well and the face. */
const STATUS_PAIRS = STATUS_COLOURS.flatMap((fg): [string, string, number][] =>
  ["--color-well", "--color-face"].map((bg): [string, string, number] => [fg, bg, TEXT]),
);
/** [foreground, background, minimum ratio] for every pairing the components use. */
const PAIRS: [string, string, number][] = [
  ...["--color-bg", "--color-surface", "--color-surface-sunken", "--color-surface-hover"].flatMap(
    (bg): [string, string, number][] => [
      ["--color-text", bg, TEXT],
      ["--color-text-muted", bg, TEXT],
      ["--color-focus", bg, UI],
    ],
  ),
  ...["--color-bg", "--color-surface", "--color-surface-sunken", "--color-surface-hover"].map(
    (bg): [string, string, number] => ["--color-accent", bg, TEXT],
  ),
  ["--color-accent", "--color-accent-subtle", TEXT],
  ["--color-accent-hover", "--color-surface", TEXT],
  ["--color-on-accent", "--color-accent", TEXT],
  ["--color-on-accent", "--color-accent-hover", TEXT],
  ["--color-on-accent-subtle", "--color-accent-subtle", TEXT],
  ["--color-focus", "--color-accent-subtle", UI],
  ["--color-badge-text", "--color-badge-bg", TEXT],
  ["--color-border-strong", "--color-surface", UI],
  ["--color-border-strong", "--color-bg", UI],
  ["--color-danger", "--color-surface", TEXT],
  ["--color-danger", "--color-danger-subtle", TEXT],
  ["--color-warning", "--color-surface", TEXT],
  ["--color-warning", "--color-warning-subtle", TEXT],
  ["--color-success", "--color-surface", TEXT],
  ["--color-success", "--color-success-subtle", TEXT],
  ...BRAND_PANEL_PAIRS,
  ...WORKSTATION_PAIRS,
  ...TITLE_BAR_PAIRS,
  ...STATUS_PAIRS,
];

/**
 * The edge of a bevel that carries the boundary of a window or control (3:1 against the
 * face and against the chassis around it). In light mode it is the darker bottom-right
 * edge. In dark mode no colour darker than the face can reach 3:1 against it, so the
 * light top-left edge carries it.
 */
const BEVEL_BOUNDARY = { light: "--color-bevel-darker", dark: "--color-bevel-light" } as const;

/**
 * Section 3.1 of docs/history/redesign/REDESIGN_BACKLOG.md, as implemented. Two values differ from the table
 * on purpose, each to meet a contrast rule the table's value missed:
 * - light chassis #d5d9df (table #d3d7dd): the KNOTS green has 4.5:1 on the page;
 * - dark bevel light #878f9a (table #4a515b, now the inner highlight): 3:1 boundary.
 */
const SECTION_3_1: Record<string, readonly [light: string, dark: string]> = {
  "--color-chassis": ["#d5d9df", "#1b1e23"],
  "--color-face": ["#e1e4e8", "#3a4049"],
  "--color-well": ["#f6f7f9", "#272b32"],
  "--color-text": ["#14181d", "#e8ebee"],
  "--color-text-muted": ["#48505a", "#adb5bf"],
  "--color-titlebar-active": ["#0f6b57", "#5fd3b0"],
  "--color-on-titlebar-active": ["#ffffff", "#0c1a16"],
  "--color-titlebar-inactive": ["#c5cad1", "#3a4049"],
  "--color-on-titlebar-inactive": ["#2b3139", "#d3d9e0"],
  "--color-bevel-light": ["#ffffff", "#878f9a"],
  "--color-bevel-light-inner": ["#f2f4f6", "#4a515b"],
  "--color-bevel-dark": ["#9aa2ad", "#15181c"],
  "--color-bevel-darker": ["#5b636e", "#08090b"],
  "--color-severity-critical": ["#b42318", "#ff8f85"],
  "--color-severity-high": ["#9a4100", "#ffab6b"],
  "--color-severity-medium": ["#6b5900", "#e6d27a"],
  "--color-severity-low": ["#2d5b77", "#93c1dc"],
  "--color-layer-bronze": ["#86501f", "#d9a06b"],
  "--color-layer-silver": ["#535c66", "#c0c8d1"],
  "--color-layer-gold": ["#765d00", "#e8c860"],
};

describe("colour tokens", () => {
  it("define the same colour tokens in light and dark", () => {
    expect(Object.keys(light).length).toBeGreaterThan(20);
    expect(Object.keys(dark).sort()).toEqual(Object.keys(light).sort());
  });

  it("use identical values for explicit dark and system dark", () => {
    expect(systemDark).toEqual(dark);
    const squash = (css: string) => css.replace(/\s+/g, " ").trim();
    expect(squash(block(tokensCss, ':root:not([data-theme="light"])'))).toBe(
      squash(block(tokensCss, ':root[data-theme="dark"]')),
    );
  });

  for (const [theme, tokens] of [
    ["light", light],
    ["dark", dark],
  ] as const) {
    it.each(PAIRS)(`${theme}: %s on %s meets %d:1`, (fg, bg, min) => {
      const [a, b] = [tokens[fg], tokens[bg]];
      expect(a, fg).toBeDefined();
      expect(b, bg).toBeDefined();
      expect(contrast(a ?? "", b ?? "")).toBeGreaterThanOrEqual(min);
    });
  }

  it("use the KNOTS palette (apps/web/public/brand/README.md): the KNOTS green is the accent and the active title bar in both themes, the brand panel stays Knot teal on Deep green", () => {
    expect(dark["--color-accent"]).toBe("#5fd3b0");
    expect(light["--color-accent"]).toBe("#0f6b57");
    for (const tokens of [light, dark]) {
      expect(tokens["--color-titlebar-active"]).toBe(tokens["--color-accent"]);
      expect(tokens["--color-brand-surface"]).toBe("#152b28");
      expect(tokens["--color-brand-mark"]).toBe("#5fd3b0");
    }
  });

  it.each(Object.entries(SECTION_3_1))(
    "use the Workstation palette of section 3.1: %s",
    (token, [lightValue, darkValue]) => {
      expect(light[token]).toBe(lightValue);
      expect(dark[token]).toBe(darkValue);
    },
  );

  it("keep the existing names on the Workstation surfaces, so pages restyle unchanged", () => {
    for (const tokens of [light, dark]) {
      expect(tokens["--color-bg"]).toBe(tokens["--color-chassis"]);
      expect(tokens["--color-surface"]).toBe(tokens["--color-well"]);
      expect(tokens["--color-focus"]).toBe(tokens["--color-accent"]);
    }
  });

  for (const [theme, tokens] of [
    ["light", light],
    ["dark", dark],
  ] as const) {
    it(`${theme}: the bevel boundary edge meets 3:1 against the face and the chassis`, () => {
      const edge = tokens[BEVEL_BOUNDARY[theme]] ?? "";
      expect(edge).not.toBe("");
      for (const bg of ["--color-face", "--color-chassis"]) {
        expect(contrast(edge, tokens[bg] ?? ""), bg).toBeGreaterThanOrEqual(UI);
      }
    });
  }

  it("computes contrast correctly (sanity check of the checker)", () => {
    expect(contrast("#000000", "#ffffff")).toBeCloseTo(21, 5);
    expect(contrast("#777777", "#ffffff")).toBeLessThan(TEXT);
  });
});

describe("global styles", () => {
  it("show a visible focus ring for keyboard focus", () => {
    expect(block(baseCss, ":focus-visible")).toMatch(
      /outline:\s*var\(--focus-ring-width\) solid var\(--color-focus\)/,
    );
  });

  it("only remove outlines where :focus-visible still applies", () => {
    for (const [file, css] of Object.entries(cssSources)) {
      const rules = [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)];
      for (const [, selector = "", body = ""] of rules) {
        if (/outline:\s*(none|0)\b/.test(body)) {
          expect(selector.trim(), file).toBe(":focus:not(:focus-visible)");
        }
      }
    }
  });

  it("bundle the Workstation fonts and use them first (NFR-01)", () => {
    for (const pkg of ["atkinson-hyperlegible-next", "chivo", "chivo-mono", "inter"]) {
      expect(baseCss).toContain(`@import "@fontsource-variable/${pkg}/wght.css"`);
    }
    const root = block(tokensCss, ":root");
    expect(root).toMatch(/--font-display:\s*"Chivo Variable"/);
    expect(root).toMatch(/--font-sans:\s*"Atkinson Hyperlegible Next Variable"/);
    expect(root).toMatch(/--font-mono:\s*"Chivo Mono Variable"/);
    expect(baseCss).toMatch(/body \{[^}]*font-family: var\(--font-body\)/);
    expect(baseCss).toMatch(/h4 \{[^}]*font-family: var\(--font-display\)/);
  });

  it("set the Workstation metrics of section 3.2", () => {
    const root = block(tokensCss, ":root");
    const value = (name: string) => new RegExp(`${name}:\\s*([^;]+);`).exec(root)?.[1];
    const fourteenPx = "0.875rem";
    const twentyTwoPx = "1.375rem";
    const eighteenPx = "1.125rem";
    const sixteenPx = "1rem";
    const centresTwentyFourPxApart = "0.375rem";
    const thirtyTwoPx = "2rem";
    const twoHundredFortyEightPx = "15.5rem";
    expect(value("--font-size-base")).toBe(fourteenPx);
    expect(value("--line-height-normal")).toBe("1.45");
    expect(value("--window-titlebar-height")).toBe(twentyTwoPx);
    expect(value("--window-control-width")).toBe(eighteenPx);
    expect(value("--window-control-height")).toBe(sixteenPx);
    expect(value("--window-control-gap")).toBe(centresTwentyFourPxApart);
    expect(value("--table-row-height")).toBe(thirtyTwoPx);
    expect(value("--layout-sidebar-width")).toBe(twoHundredFortyEightPx);
    for (const radius of ["--radius-sm", "--radius-md", "--radius-lg"]) {
      expect(value(radius), radius).toBe("0");
    }
    expect(value("--duration-press")).toBe("80ms");
  });

  it("define every class that classes.ts names", () => {
    const names = Object.values(classes);
    expect(names).toEqual(
      expect.arrayContaining([
        "bevel-raised",
        "bevel-sunken",
        "bevel-well",
        "bevel-pressed",
        "bevel-button",
        "titlebar",
        "titlebar-active",
      ]),
    );
    for (const name of names) expect(baseCss, name).toMatch(new RegExp(`\\.${name}\\b`));
  });

  it("press the bevel in on :active and aria-pressed, and colour bevels from tokens", () => {
    const pressed = block(baseCss, '.bevel-button[aria-pressed="true"]');
    expect(baseCss).toMatch(/\.bevel-pressed,\s*\.bevel-button:active:not\(:disabled\),/);
    expect(pressed).toMatch(/border-color: var\(--color-bevel-darker\)/);
    expect(block(baseCss, ".titlebar")).toMatch(/background: var\(--color-titlebar-inactive\)/);
    expect(block(baseCss, ".titlebar-active")).toMatch(
      /background: var\(--color-titlebar-active\);\s*color: var\(--color-on-titlebar-active\)/,
    );
    const helpers = baseCss.slice(baseCss.indexOf(".bevel-raised {"));
    expect(helpers.match(/#[0-9a-f]{3,8}\b|rgba?\(|hsla?\(/gi)).toBeNull();
  });

  it("respect reduced motion", () => {
    expect(baseCss).toContain("@media (prefers-reduced-motion: reduce)");
  });
});

describe("CSS modules", () => {
  const modules = Object.entries(cssSources).filter(([file]) => file.endsWith(".module.css"));

  it("are found", () => {
    expect(modules.length).toBeGreaterThan(0);
  });

  it("take colours from tokens only", () => {
    for (const [file, css] of modules) {
      expect(css.match(/#[0-9a-f]{3,8}\b|rgba?\(|hsla?\(/gi), file).toBeNull();
    }
  });

  it("never load anything from another host", () => {
    for (const [file, css] of Object.entries(cssSources)) {
      expect(css.match(/url\(\s*["']?(https?:)?\/\//gi), file).toBeNull();
      expect(css.match(/@import\s+(url\()?\s*["']?(https?:)?\/\//gi), file).toBeNull();
    }
  });

  it("collapse the layout for narrow screens (400px)", () => {
    const layout = cssSources["../shell/Layout.module.css"] ?? "";
    const sidebar = cssSources["../shell/Sidebar.module.css"] ?? "";
    expect(layout).toContain("@media (max-width: 63.99rem)");
    expect(sidebar).toMatch(/@media \(max-width: 63\.99rem\)[\s\S]*data-open="true"/);
  });
});

import { screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { fireEverything, inertProblems, markdownProblems } from "../activity/test/inert";
import { HOSTILE_HTML, MARKDOWN_PAYLOADS, XSS_MARK, xssRan } from "../activity/test/payloads";
import { serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { content, FLOW_ID, serveFlows } from "./test/fixtures";

/**
 * Notebook XSS suite (NFR-11, KN-025 acceptance), in the style of the activity feed's
 * (VS-034): a notebook whose markdown HTML, sources, outputs, test file and diff carry
 * hostile payloads must render inert. jsdom runs inline handlers here, so a payload that
 * survived would mark the document when its event fires.
 */
const hit = `document.documentElement.dataset.${XSS_MARK}=1`;

/** A PNG signature followed by garbage instead of an IHDR chunk. */
const PNG_SIGNATURE_WITHOUT_IHDR = btoa(`\x89PNG\r\n\x1a\n<svg onload="${hit}"></svg>-----------`);

/** SVG, HTML and script disguised as PNG output (base64 of the markup). */
const FAKE_PNGS = [
  btoa(`<svg xmlns="http://www.w3.org/2000/svg" onload="${hit}"><script>${hit}</script></svg>`),
  btoa(`<html><body onload="${hit}"></body></html>`),
  btoa(`GIF89a<script>${hit}</script>`),
  PNG_SIGNATURE_WITHOUT_IHDR,
];
/** A real 1×1 PNG. */
const PNG_1X1 =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

const TEXT_PAYLOADS = [...MARKDOWN_PAYLOADS, ...HOSTILE_HTML.slice(0, 12)];

function clearMark() {
  document.documentElement.removeAttribute(
    `data-${XSS_MARK.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`,
  );
}
beforeEach(clearMark);
afterEach(clearMark);

function hostileNotebook() {
  const markdown = HOSTILE_HTML.map((html, index) => ({
    index,
    cellType: "markdown",
    source: MARKDOWN_PAYLOADS[index % MARKDOWN_PAYLOADS.length] ?? "",
    html,
  }));
  const base = markdown.length;
  const code = TEXT_PAYLOADS.map((payload, offset) => ({
    index: base + offset,
    cellType: offset % 2 === 0 ? "code" : "raw",
    source: payload,
    outputs: [
      { kind: "text", text: payload },
      { kind: "error", text: `Traceback ${payload}` },
      { kind: "image", text: payload, imagePngBase64: FAKE_PNGS[offset % FAKE_PNGS.length] },
    ],
  }));
  /** Markdown cells without server HTML fall back to their source, as text. */
  const fallback = MARKDOWN_PAYLOADS.map((source, offset) => ({
    index: base + code.length + offset,
    cellType: "markdown",
    source,
    html: "",
  }));
  return [...markdown, ...code, ...fallback];
}

async function openHostile() {
  serveMe(["platform_admin"], [], "admin2");
  serveFlows({
    content: () => content({ cells: hostileNotebook(), testSource: TEXT_PAYLOADS.join("\n") }),
  });
  await renderApp(`/admin/flows/${FLOW_ID}/versions/2`, { entityDrawer: false });
  const main = screen.getByRole("main");
  await within(main).findAllByText(/Markdown cell 0/);
  return main;
}

const HEAVY = { timeout: 60_000 };

describe("the harness detects execution (positive control)", () => {
  it("an unsanitized handler marks the document", () => {
    const container = document.createElement("div");
    container.innerHTML = `<p onclick="${hit}">x</p>`;
    document.body.append(container);
    fireEverything(container);
    expect(xssRan()).toBe(true);
    container.remove();
  });
});

describe("notebook rendering", () => {
  it(
    "never runs a script from markdown cells, sources, outputs or the test file",
    HEAVY,
    async () => {
      const main = await openHostile();
      expect(markdownProblems(main)).toEqual([]);
      expect(
        main.querySelector("script, svg, math, img, iframe, object, embed, style, form"),
      ).toBeNull();
      for (const element of main.querySelectorAll("*")) {
        for (const attribute of element.attributes) {
          expect(attribute.name.startsWith("on"), `${attribute.name} on ${element.tagName}`).toBe(
            false,
          );
        }
      }
      for (const link of main.querySelectorAll("a[href]")) {
        expect(link.getAttribute("href")).not.toMatch(/^\s*(javascript|vbscript|data):/i);
      }
      fireEverything(main);
      expect(xssRan()).toBe(false);
    },
  );

  it("shows code, outputs and the test file as escaped text", HEAVY, async () => {
    const main = await openHostile();
    const pres = [...main.querySelectorAll("pre")];
    const texts = pres.map((pre) => pre.textContent ?? "");
    expect(texts).toContain(`<script>${hit}</script>`);
    expect(texts).toContain(`<svg onload=${hit}>`);
    expect(texts.some((text) => text.includes(TEXT_PAYLOADS.join("\n")))).toBe(true);
    for (const pre of pres) {
      expect(inertProblems(pre).filter((p) => !p.startsWith("tag <span>"))).toEqual([]);
      const parsedMarkup = pre.querySelector(":not(code)");
      expect(parsedMarkup).toBeNull();
    }
  });

  it("drops image outputs that are not real PNGs and never displays images", HEAVY, async () => {
    const main = await openHostile();
    const removed = within(main).getAllByText("Image output removed: it is not a valid PNG image.");
    expect(removed.length).toBe(TEXT_PAYLOADS.length);
    expect(main.querySelector("img, [src], [srcset]")).toBeNull();
    expect(main.innerHTML).not.toMatch(/data:image|blob:/);
  });
});

describe("valid PNG output", () => {
  it("is described as text, because the CSP allows no data: or blob: images", async () => {
    serveMe(["platform_admin"], [], "admin2");
    serveFlows({
      content: () =>
        content({
          cells: [
            { index: 0, cellType: "markdown", source: "# Plot", html: "<h1>Plot</h1>" },
            {
              index: 1,
              cellType: "code",
              source: "knots.plot_counts()",
              outputs: [{ kind: "image", imagePngBase64: PNG_1X1 }],
            },
          ],
        }),
    });
    await renderApp(`/admin/flows/${FLOW_ID}/versions/2`, { entityDrawer: false });
    const main = screen.getByRole("main");
    expect(await within(main).findByText(/PNG image, 1 × 1 px/)).toBeTruthy();
    expect(main.querySelector("img")).toBeNull();
  });
});

describe("diff", () => {
  it("renders hostile sources of both versions as text", HEAVY, async () => {
    serveMe(["platform_admin"], [], "admin2");
    serveFlows({
      content: (n) =>
        n === 1
          ? content({ version: 1, cells: [{ index: 0, cellType: "code", source: "x = 1" }] })
          : content({ cells: hostileNotebook(), testSource: `<img src=x onerror=${hit}>` }),
    });
    await renderApp(`/admin/flows/${FLOW_ID}/diff?from=1&to=2`, { entityDrawer: false });
    const main = screen.getByRole("main");
    await within(main).findAllByText(/cell 0 → 0, changed|cell \d+, added/);
    expect(main.querySelector("script, svg, math, img, iframe, object, style, form")).toBeNull();
    expect(main.textContent).toContain(`<svg onload=${hit}>`);
    expect(main.textContent).toContain(`<img src=x onerror=${hit}>`);
    fireEverything(main);
    expect(xssRan()).toBe(false);
  });
});

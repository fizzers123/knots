import type { Locator, Page } from "@playwright/test";

import {
  CAPTION_BAND_PX,
  bandProblems,
  centre,
  centreDelta,
  scrollDelta,
  type Box,
} from "./geometry";

const CAPTION_KEY = "knots-video-caption";
const CAPTION_FITS_KEY = "knots-video-caption-fits";
const CURSOR_KEY = "knots-video-cursor";

/** Mouse moves per glide: a straight, even path to the target, never a jump or a jitter. */
const GLIDE_STEPS = 30;
const SETTLE_MS = 350;

/** Scroll rounds per target: nested scroll containers may each need one. */
const SCROLL_ROUNDS = 4;
const STILL_POLL_MS = 80;
const STILL_TIMEOUT_MS = 2_500;

interface OverlayKeys {
  caption: string;
  fits: string;
  cursor: string;
  bandPx: number;
}

/**
 * Runs in the page before its own scripts (Playwright's init script, outside the page's
 * CSP): a caption bar and a drawn cursor, in a closed shadow root so the page's own
 * accessibility tree and Playwright's locators never see them. The caption and the cursor
 * position live in sessionStorage, so they stay in place across a navigation. The bar is
 * exactly `bandPx` high (`CAPTION_BAND_PX`, OS-015), and it records whether the caption fits
 * in it, so a caption is never cut off.
 */
function installOverlay(keys: OverlayKeys): void {
  const mount = (): void => {
    const host = document.createElement("div");
    host.setAttribute("aria-hidden", "true");
    const root = host.attachShadow({ mode: "closed" });
    const bar = document.createElement("div");
    Object.assign(bar.style, {
      position: "fixed",
      left: "0",
      right: "0",
      bottom: "0",
      height: `${keys.bandPx}px`,
      boxSizing: "border-box",
      padding: "10px 32px",
      alignItems: "center",
      justifyContent: "center",
      overflow: "hidden",
      background: "rgba(15, 23, 42, 0.88)",
      color: "#f8fafc",
      font: "500 19px/1.4 system-ui, sans-serif",
      textAlign: "center",
      zIndex: "2147483646",
      pointerEvents: "none",
    });
    const cursor = document.createElement("div");
    Object.assign(cursor.style, {
      position: "fixed",
      width: "22px",
      height: "22px",
      marginLeft: "-11px",
      marginTop: "-11px",
      borderRadius: "50%",
      background: "rgba(245, 158, 11, 0.55)",
      border: "2px solid rgba(180, 83, 9, 0.95)",
      zIndex: "2147483647",
      pointerEvents: "none",
      transition: "transform 120ms ease-out",
    });
    root.append(bar, cursor);
    document.documentElement.append(host);

    const showCaption = (): void => {
      const text = sessionStorage.getItem(keys.caption) ?? "";
      bar.textContent = text;
      bar.style.display = text === "" ? "none" : "flex";
      sessionStorage.setItem(keys.fits, String(bar.scrollHeight <= bar.clientHeight));
    };
    const placeCursor = (x: number, y: number): void => {
      cursor.style.left = `${x}px`;
      cursor.style.top = `${y}px`;
    };
    const saved = (sessionStorage.getItem(keys.cursor) ?? "640,360").split(",").map(Number);
    placeCursor(saved[0] ?? 640, saved[1] ?? 360);
    showCaption();
    window.addEventListener("knots-video-caption", showCaption);
    window.addEventListener(
      "mousemove",
      (event) => {
        placeCursor(event.clientX, event.clientY);
        sessionStorage.setItem(keys.cursor, `${event.clientX},${event.clientY}`);
      },
      { capture: true, passive: true },
    );
    window.addEventListener(
      "mousedown",
      () => {
        cursor.style.transform = "scale(0.7)";
      },
      { capture: true, passive: true },
    );
    window.addEventListener(
      "mouseup",
      () => {
        cursor.style.transform = "scale(1)";
      },
      { capture: true, passive: true },
    );
  };
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mount, { once: true });
  } else {
    mount();
  }
}

export async function addOverlay(page: Page): Promise<void> {
  await page.addInitScript(installOverlay, {
    caption: CAPTION_KEY,
    fits: CAPTION_FITS_KEY,
    cursor: CURSOR_KEY,
    bandPx: CAPTION_BAND_PX,
  });
}

/** Shows the caption in the band; the take fails when it does not fit there whole. */
export async function caption(page: Page, text: string): Promise<void> {
  const fits = await page.evaluate(
    ([key, fitsKey, value]) => {
      sessionStorage.setItem(key, value);
      window.dispatchEvent(new Event("knots-video-caption"));
      return sessionStorage.getItem(fitsKey);
    },
    [CAPTION_KEY, CAPTION_FITS_KEY, text] as const,
  );
  if (fits !== "true") throw new Error(`caption: does not fit in the caption band: ${text}`);
}

/**
 * Scrolls the target's nearest scroll container (the page itself when it has none),
 * smoothly, as a person would. The caption band covers the bottom of the viewport, so a
 * container whose last element would stay under it gets that much room at its end
 * (bottom padding, which only ever shows under the band) before it scrolls.
 */
async function scrollBy(target: Locator, delta: number): Promise<void> {
  await target.evaluate((element, by) => {
    const scrolls = (node: HTMLElement): boolean =>
      /(auto|scroll|overlay)/.test(getComputedStyle(node).overflowY) &&
      node.scrollHeight > node.clientHeight + 1;
    let container = element.parentElement;
    while (container !== null && !scrolls(container)) container = container.parentElement;
    const scroller = container ?? document.scrollingElement ?? document.documentElement;
    const padded = container ?? document.body;
    const room = scroller.scrollHeight - scroller.clientHeight - scroller.scrollTop;
    if (by > room) {
      const padding = parseFloat(getComputedStyle(padded).paddingBottom) || 0;
      padded.style.paddingBottom = `${padding + Math.ceil(by - room)}px`;
    }
    scroller.scrollBy({ top: by, behavior: "smooth" });
  }, delta);
}

async function box(target: Locator): Promise<Box> {
  const found = await target.boundingBox();
  if (found === null) throw new Error("pointer: the target has no box on screen");
  return found;
}

/** The target's box once a smooth scroll has come to rest. */
async function stillBox(target: Locator): Promise<Box> {
  let last = await box(target);
  for (let waited = 0; waited < STILL_TIMEOUT_MS; waited += STILL_POLL_MS) {
    await target.page().waitForTimeout(STILL_POLL_MS);
    const next = await box(target);
    if (next.x === last.x && next.y === last.y && next.height === last.height) return next;
    last = next;
  }
  return last;
}

async function coveredAt(target: Locator, point: { x: number; y: number }): Promise<boolean> {
  return target.evaluate((element, at) => {
    const hit = document.elementFromPoint(at.x, at.y);
    return hit === null || !(hit === element || element.contains(hit));
  }, point);
}

/**
 * Scrolls until the target lies between the top margin and the caption band's margin
 * (`geometry.ts`), and into the middle of that area when something of the page covers it
 * (a sticky header, a floating panel), then checks it: the take fails, rather than
 * records, when the target still reaches into the band, starts above the viewport, or is
 * covered at the point the pointer would go to.
 */
export async function reveal(page: Page, target: Locator, label: string): Promise<Box> {
  const viewport = page.viewportSize();
  if (viewport === null) throw new Error("pointer: the page has no viewport size");
  await target.waitFor({ state: "visible" });
  let current = await box(target);
  for (let round = 0; round < SCROLL_ROUNDS; round += 1) {
    const delta = scrollDelta(current, viewport.height);
    if (delta === 0) break;
    await scrollBy(target, delta);
    current = await stillBox(target);
  }
  if (await coveredAt(target, centre(current))) {
    await scrollBy(target, centreDelta(current, viewport.height));
    current = await stillBox(target);
  }
  const problems = bandProblems(current, viewport.height);
  if (await coveredAt(target, centre(current))) problems.push("is covered at its centre");
  if (problems.length > 0) {
    throw new Error(`pointer: the target "${label}" ${problems.join(", ")}`);
  }
  return current;
}

/** A moment the pointer rests on a target: what the reviewer's still per click shows. */
export type MarkPointer = (label: string) => void;

/**
 * The drawn pointer of the take. Every glide reveals its target above the caption band
 * first, then moves evenly onto its centre and records a mark for the still of that click.
 */
export class Pointer {
  constructor(
    private readonly page: Page,
    private readonly mark: MarkPointer,
  ) {}

  async glide(target: Locator, label: string): Promise<void> {
    const at = centre(await reveal(this.page, target, label));
    await this.page.mouse.move(at.x, at.y, { steps: GLIDE_STEPS });
    await this.page.waitForTimeout(SETTLE_MS);
    const settled = await reveal(this.page, target, label);
    const now = centre(settled);
    if (Math.abs(now.x - at.x) > 1 || Math.abs(now.y - at.y) > 1) {
      await this.page.mouse.move(now.x, now.y, { steps: 8 });
    }
    this.mark(label);
  }

  async glideAndClick(target: Locator, label: string): Promise<void> {
    await this.glide(target, label);
    await target.click();
  }
}

/** Scrolls the element into view smoothly, as a person would, and waits until it settled. */
export async function smoothScrollTo(target: Locator): Promise<void> {
  await target.evaluate((element) => {
    element.scrollIntoView({ behavior: "smooth", block: "start" });
  });
  await target.page().waitForTimeout(1_200);
}

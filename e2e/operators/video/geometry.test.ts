import { describe, expect, it } from "vitest";

import {
  BAND_MARGIN_PX,
  CAPTION_BAND_PX,
  TOP_MARGIN_PX,
  bandProblems,
  centreDelta,
  freeArea,
  scrollDelta,
  type Box,
} from "./geometry";

const VIEWPORT_HEIGHT = 720;
const BAND_TOP = VIEWPORT_HEIGHT - CAPTION_BAND_PX;
const FREE_BOTTOM = BAND_TOP - BAND_MARGIN_PX;

function box(y: number, height: number): Box {
  return { x: 100, y, width: 120, height };
}

describe("the pointer is never behind the caption band (OS-015)", () => {
  it("leaves the band and its margin out of the free area", () => {
    expect(CAPTION_BAND_PX).toBe(96);
    expect(freeArea(VIEWPORT_HEIGHT)).toEqual({ top: TOP_MARGIN_PX, bottom: FREE_BOTTOM });
  });

  it("does not scroll a box that is already clear", () => {
    expect(scrollDelta(box(200, 40), VIEWPORT_HEIGHT)).toBe(0);
    expect(bandProblems(box(200, 40), VIEWPORT_HEIGHT)).toEqual([]);
  });

  it("scrolls a box under the band up until it ends above the band's margin", () => {
    const tabs = box(650, 36);
    expect(bandProblems(tabs, VIEWPORT_HEIGHT)).toEqual(["reaches into the caption band"]);
    const delta = scrollDelta(tabs, VIEWPORT_HEIGHT);
    expect(delta).toBe(650 + 36 - FREE_BOTTOM);
    expect(bandProblems(box(650 - delta, 36), VIEWPORT_HEIGHT)).toEqual([]);
  });

  it("scrolls a box that straddles the band's edge", () => {
    const straddling = box(BAND_TOP - 10, 30);
    expect(bandProblems(straddling, VIEWPORT_HEIGHT)).toEqual(["reaches into the caption band"]);
    expect(scrollDelta(straddling, VIEWPORT_HEIGHT)).toBe(BAND_TOP + 20 - FREE_BOTTOM);
  });

  it("scrolls a box that ends exactly on the band's edge into the margin", () => {
    const touching = box(BAND_TOP - 30, 30);
    expect(bandProblems(touching, VIEWPORT_HEIGHT)).toEqual([]);
    expect(scrollDelta(touching, VIEWPORT_HEIGHT)).toBe(BAND_MARGIN_PX);
  });

  it("scrolls a box above the top down to the top margin", () => {
    const above = box(-50, 40);
    expect(bandProblems(above, VIEWPORT_HEIGHT)).toEqual(["starts above the viewport"]);
    expect(scrollDelta(above, VIEWPORT_HEIGHT)).toBe(-50 - TOP_MARGIN_PX);
  });

  it("refuses a box too tall to show whole above the band", () => {
    const tall = box(300, BAND_TOP + 1);
    expect(scrollDelta(tall, VIEWPORT_HEIGHT)).toBe(300 - TOP_MARGIN_PX);
    expect(bandProblems(box(TOP_MARGIN_PX, BAND_TOP + 1), VIEWPORT_HEIGHT)).toEqual([
      "reaches into the caption band",
      "is taller than the space above the caption band",
    ]);
  });

  it("centres a covered box in the free area", () => {
    const underHeader = box(30, 20);
    const delta = centreDelta(underHeader, VIEWPORT_HEIGHT);
    expect(delta).toBe(40 - (TOP_MARGIN_PX + FREE_BOTTOM) / 2);
    const moved = box(30 - delta, 20);
    expect(moved.y + moved.height / 2).toBe((TOP_MARGIN_PX + FREE_BOTTOM) / 2);
    expect(bandProblems(moved, VIEWPORT_HEIGHT)).toEqual([]);
  });
});

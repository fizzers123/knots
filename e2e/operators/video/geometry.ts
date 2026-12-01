/**
 * Where the drawn pointer may go (OS-015): never behind the caption bar. The bar is the
 * overlay's own fixed band at the bottom of the viewport, `CAPTION_BAND_PX` high; a pointer
 * target and every highlighted element must end above it, with `BAND_MARGIN_PX` to spare
 * after scrolling, and start below the top margin.
 */
export const CAPTION_BAND_PX = 96;
export const BAND_MARGIN_PX = 16;
export const TOP_MARGIN_PX = 16;

export interface Box {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface FreeArea {
  top: number;
  bottom: number;
}

/** The part of the viewport a pointer target is scrolled into. */
export function freeArea(viewportHeight: number): FreeArea {
  return { top: TOP_MARGIN_PX, bottom: viewportHeight - CAPTION_BAND_PX - BAND_MARGIN_PX };
}

/**
 * How far to scroll (positive: the content moves up) so that the box lies in the free area;
 * 0 when it already does. A box taller than the free area is aligned at the top and still
 * fails `bandProblems`.
 */
export function scrollDelta(box: Box, viewportHeight: number): number {
  const area = freeArea(viewportHeight);
  const bottom = box.y + box.height;
  if (box.height > area.bottom - area.top || box.y < area.top) return box.y - area.top;
  if (bottom > area.bottom) return bottom - area.bottom;
  return 0;
}

/**
 * Why the pointer may not go to this box: it reaches into the caption band, it starts above
 * the viewport, or it is too tall to show whole above the band. Empty when it may.
 */
export function bandProblems(box: Box, viewportHeight: number): string[] {
  const problems: string[] = [];
  const bandTop = viewportHeight - CAPTION_BAND_PX;
  if (box.y + box.height > bandTop) problems.push("reaches into the caption band");
  if (box.y < 0) problems.push("starts above the viewport");
  if (box.height > bandTop) problems.push("is taller than the space above the caption band");
  return problems;
}

/**
 * How far to scroll so that the box's centre sits in the middle of the free area: the way
 * out when the page's own sticky header or a floating panel covers a target near the top.
 */
export function centreDelta(box: Box, viewportHeight: number): number {
  const area = freeArea(viewportHeight);
  return Math.round(box.y + box.height / 2 - (area.top + area.bottom) / 2);
}

export function centre(box: Box): { x: number; y: number } {
  return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
}

import type { ConnectorState, SignalCountBucket, StatsBucket } from "@vibesoar/contracts-ts";

/**
 * The two fixed windows of `getSourceStats` (KN-013): 24 hours by hour, 30 days by day.
 *
 * Pure helpers of the sources dashboard: the fixed windows, the bucket series of one
 * source and the geometry of its stacked bar chart. Counts only, no business data.
 */
export const WINDOWS = ["24h", "30d"] as const;
export type StatsWindow = (typeof WINDOWS)[number];

export const WINDOW_BUCKET: Readonly<Record<StatsWindow, StatsBucket>> = {
  "24h": "hour",
  "30d": "day",
};

const HOUR = 3_600_000;
export const BUCKET_MS: Readonly<Record<StatsBucket, number>> = { hour: HOUR, day: 24 * HOUR };

/** Stacking order, bottom to top. "New" is what no other disposition took. */
export const DISPOSITIONS = ["correlated", "new", "suppressed", "falsePositive"] as const;
export type ChartDisposition = (typeof DISPOSITIONS)[number];

export interface Slot {
  /** ISO start of the hour or day. */
  start: string;
  correlated: number;
  new: number;
  suppressed: number;
  falsePositive: number;
  /** Signals received (accepted) in the slot. */
  received: number;
  /** Items rejected at the boundary (malformed); not part of the stack. */
  rejected: number;
  /** Height of the stack: the sum of the four dispositions. */
  total: number;
}

/** The largest series the contract allows (`buckets` maxItems). */
const MAX_SLOTS = 744;

function emptySlot(start: number): Slot {
  return {
    start: new Date(start).toISOString(),
    correlated: 0,
    new: 0,
    suppressed: 0,
    falsePositive: 0,
    received: 0,
    rejected: 0,
    total: 0,
  };
}

/**
 * Every hour or day of the window `[from, to)`, with the source's buckets added to the
 * slot they start in; hours or days without a bucket count zero, buckets outside the
 * window are left out. Masked counts (1 to 4 shown as 0) can make the dispositions
 * exceed `received`; "new" is then 0, never negative.
 */
export function buildSlots(
  buckets: readonly SignalCountBucket[],
  bucket: StatsBucket,
  from: string,
  to: string,
): Slot[] {
  const step = BUCKET_MS[bucket];
  const start = Date.parse(from);
  const end = Date.parse(to);
  if (Number.isNaN(start) || Number.isNaN(end) || end <= start) return [];
  const count = Math.min(Math.ceil((end - start) / step), MAX_SLOTS);
  const slots = Array.from({ length: count }, (_, index) => emptySlot(start + index * step));
  for (const item of buckets) {
    const index = Math.floor((Date.parse(item.start) - start) / step);
    const slot = slots[index];
    if (slot === undefined) continue;
    slot.received += item.received;
    slot.correlated += item.correlated;
    slot.suppressed += item.suppressed;
    slot.falsePositive += item.falsePositive;
    slot.rejected += item.errors;
  }
  for (const slot of slots) {
    slot.new = Math.max(0, slot.received - slot.correlated - slot.suppressed - slot.falsePositive);
    slot.total = slot.correlated + slot.new + slot.suppressed + slot.falsePositive;
  }
  return slots;
}

/** A round axis maximum at or above `value` (1, 2, 2.5 or 5 times a power of ten). */
export function niceMax(value: number): number {
  if (value <= 0) return 1;
  const power = 10 ** Math.floor(Math.log10(value));
  for (const factor of [1, 2, 2.5, 5, 10]) {
    if (factor * power >= value) return factor * power;
  }
  return 10 * power;
}

export const CHART = {
  width: 640,
  height: 220,
  left: 48,
  right: 8,
  top: 12,
  bottom: 28,
} as const;

export interface Segment {
  disposition: ChartDisposition;
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface Bar {
  slot: Slot;
  /** Centre of the bar, for the axis label. */
  centre: number;
  segments: Segment[];
}

export interface ChartLayout {
  max: number;
  bars: Bar[];
  /** Y positions of the gridlines at 0, half and the maximum. */
  ticks: { value: number; y: number }[];
  plotBottom: number;
  plotLeft: number;
  plotRight: number;
}

const round = (value: number) => Math.round(value * 100) / 100;

/** Stacked bars of the slots in the chart's viewBox, bottom to top in `DISPOSITIONS`. */
export function layoutChart(slots: readonly Slot[]): ChartLayout {
  const plotLeft = CHART.left;
  const plotRight = CHART.width - CHART.right;
  const plotTop = CHART.top;
  const plotBottom = CHART.height - CHART.bottom;
  const plotHeight = plotBottom - plotTop;
  const max = niceMax(Math.max(0, ...slots.map((slot) => slot.total)));
  const band = slots.length === 0 ? 0 : (plotRight - plotLeft) / slots.length;
  const width = round(Math.max(1, band * 0.72));
  const bars = slots.map((slot, index) => {
    const x = round(plotLeft + index * band + (band - width) / 2);
    let top = plotBottom;
    const segments: Segment[] = [];
    for (const disposition of DISPOSITIONS) {
      const value = slot[disposition];
      if (value <= 0) continue;
      const height = (value / max) * plotHeight;
      top -= height;
      segments.push({ disposition, x, y: round(top), width, height: round(height) });
    }
    return { slot, centre: round(plotLeft + index * band + band / 2), segments };
  });
  const ticks = [0, max / 2, max].map((value) => ({
    value,
    y: round(plotBottom - (value / max) * plotHeight),
  }));
  return { max, bars, ticks, plotBottom, plotLeft, plotRight };
}

/** Every `n`th slot carries an axis label: 6 hours, 5 days. */
export const LABEL_EVERY: Readonly<Record<StatsBucket, number>> = { hour: 6, day: 5 };

/** "07:00" for an hour, "27 Oct" for a day, in the browser's zone. */
export function formatSlot(iso: string, bucket: StatsBucket, locale: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(
    locale,
    bucket === "hour"
      ? { hour: "2-digit", minute: "2-digit", hourCycle: "h23" }
      : { day: "numeric", month: "short" },
  ).format(date);
}

/** The full slot name for tooltips and the table: day and hour, or the day. */
export function formatSlotLong(iso: string, bucket: StatsBucket, locale: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(
    locale,
    bucket === "hour"
      ? { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }
      : { weekday: "short", day: "numeric", month: "short", year: "numeric" },
  ).format(date);
}

/** True if the source reports a problem: errors, lag or silence (derived by the API). */
export function needsAttention(source: { state: ConnectorState }): boolean {
  return source.state !== "ok";
}

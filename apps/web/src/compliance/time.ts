import { useEffect, useState } from "react";

import type { Translate } from "../i18n";

const MINUTE = 60_000;

/**
 * Deadline times and countdowns. Every time shown comes straight from the API
 * timestamp; the browser only formats it (to the minute) and subtracts the clock.
 *
 * "30 Oct 2026, 08:42 CET": date, 24-hour time to the minute and the zone. Seconds
 * are cut off, never rounded, so the minute shown is the API's minute.
 * `timeZone` defaults to the browser's zone.
 */
export function formatDateTime(iso: string, locale: string, timeZone?: string): string {
  return new Intl.DateTimeFormat(locale, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
    timeZoneName: "short",
    ...(timeZone === undefined ? {} : { timeZone }),
  }).format(new Date(iso));
}

export interface Remaining {
  overdue: boolean;
  days: number;
  hours: number;
  minutes: number;
  /** Whole minutes between now and the deadline (cut off, not rounded). */
  totalMinutes: number;
}

export function remaining(dueAt: string, now: number): Remaining {
  const diff = Date.parse(dueAt) - now;
  const totalMinutes = Math.floor(Math.abs(diff) / MINUTE);
  return {
    overdue: diff < 0,
    days: Math.floor(totalMinutes / 1440),
    hours: Math.floor((totalMinutes % 1440) / 60),
    minutes: totalMinutes % 60,
    totalMinutes,
  };
}

export function formatRemaining(left: Remaining, t: Translate): string {
  if (left.totalMinutes === 0) return t("compliance.countdown.dueNow");
  const time =
    left.days > 0
      ? t("compliance.duration.dhm", { days: left.days, hours: left.hours, minutes: left.minutes })
      : left.hours > 0
        ? t("compliance.duration.hm", { hours: left.hours, minutes: left.minutes })
        : t("compliance.duration.m", { minutes: left.minutes });
  return t(left.overdue ? "compliance.countdown.overdue" : "compliance.countdown.left", { time });
}

/** The current time, refreshed every `intervalMs` so countdowns tick. */
export function useNow(intervalMs = 15_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(id);
  }, [intervalMs]);
  return now;
}

/** `<input type="datetime-local">` value for a time, in the browser's zone. */
export function toLocalInputValue(ms: number): string {
  const date = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return (
    `${String(date.getFullYear())}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}`
  );
}

/** A datetime-local value (browser zone) as an ISO timestamp with zone, or undefined. */
export function fromLocalInputValue(value: string): string | undefined {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(value)) return undefined;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

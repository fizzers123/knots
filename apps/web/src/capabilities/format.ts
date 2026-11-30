import type { Translate } from "../i18n";

/**
 * Numbers, spans and times as the capability pages show them. Pure, so they are unit
 * tested; the words come from the catalog through `t`.
 *
 * "3.3k", "47.2k", "1.21M"; counts below 1000 as they are.
 */
export function compactCount(value: number, locale: string): string {
  if (value < 1000) return new Intl.NumberFormat(locale).format(value);
  const [divisor, unit] = value < 1_000_000 ? [1000, "k"] : [1_000_000, "M"];
  const scaled = value / divisor;
  const digits = unit === "k" ? (scaled < 100 ? 1 : 0) : scaled < 10 ? 2 : 1;
  const format = new Intl.NumberFormat(locale, {
    maximumFractionDigits: digits,
    minimumFractionDigits: digits,
  });
  return `${format.format(scaled)}${unit}`;
}

export function count(value: number, locale: string): string {
  return new Intl.NumberFormat(locale).format(value);
}

/** "18 s", "6 min 40 s", "26 h", "2 d": the largest two units, as the mockup writes them. */
export function span(seconds: number, t: Translate): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return t("capabilities.span.s", { s });
  if (s < 3600) {
    const minutes = Math.floor(s / 60);
    const rest = s % 60;
    return rest === 0
      ? t("capabilities.span.min", { min: minutes })
      : t("capabilities.span.minS", { min: minutes, s: rest });
  }
  if (s < 86_400) {
    const hours = Math.floor(s / 3600);
    const minutes = Math.floor((s % 3600) / 60);
    return minutes === 0
      ? t("capabilities.span.h", { h: hours })
      : t("capabilities.span.hMin", { h: hours, min: minutes });
  }
  return t("capabilities.span.d", { d: Math.floor(s / 86_400) });
}

/** "14:32:01 UTC", or with the date when it is not today ("29 Oct 14:30 UTC"). */
export function utcTime(iso: string, locale: string, now: Date, seconds = false): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  const time = new Intl.DateTimeFormat(locale, {
    hour: "2-digit",
    minute: "2-digit",
    ...(seconds ? { second: "2-digit" } : {}),
    hour12: false,
    timeZone: "UTC",
  }).format(date);
  const sameDay = date.toISOString().slice(0, 10) === now.toISOString().slice(0, 10);
  if (sameDay) return `${time} UTC`;
  const day = new Intl.DateTimeFormat(locale, {
    day: "numeric",
    month: "short",
    timeZone: "UTC",
  }).format(date);
  return `${day} ${time} UTC`;
}

/** "Fr 30 Oct" for a column of the Bronze grid (UTC days). */
export function dayLabel(day: string, locale: string): string {
  const date = new Date(`${day}T00:00:00Z`);
  if (Number.isNaN(date.getTime())) return day;
  return new Intl.DateTimeFormat(locale, {
    weekday: "short",
    day: "numeric",
    month: "short",
    timeZone: "UTC",
  }).format(date);
}

export function shortSha(sha: string): string {
  return sha.slice(0, 7);
}

/** "58 MiB". */
export function mebibytes(bytes: number, locale: string): string {
  return `${new Intl.NumberFormat(locale, { maximumFractionDigits: 0 }).format(bytes / 1048576)} MiB`;
}

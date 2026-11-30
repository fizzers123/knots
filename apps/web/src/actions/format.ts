import type { Locale } from "../i18n";

/** Dates in the bank's time zone, so every reader sees the same day and time. */
export const DISPLAY_TIME_ZONE = "Europe/Zurich";

export function formatDateTime(iso: string, locale: Locale): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(locale, {
    dateStyle: "medium",
    timeStyle: "short",
    timeZone: DISPLAY_TIME_ZONE,
  }).format(date);
}

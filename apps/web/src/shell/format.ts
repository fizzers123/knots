import { useMemo } from "react";

import { useLocale } from "../i18n";

/**
 * Shared date and time formatting (UX WP3). KNOTS shows every date and time in the bank's
 * time zone, Europe/Zurich, so an analyst in Zurich and an approver at the EU subsidiary
 * read the same deadline. The exact API value belongs in `<time dateTime>`; these helpers
 * only make the visible text. Features import them from here instead of building their own
 * `Intl.DateTimeFormat`.
 *
 * The bank's time zone. Every visible date and time uses it.
 */
export const DISPLAY_TIME_ZONE = "Europe/Zurich";

export type DateTimeStyle = "dateTime" | "date" | "time";

const STYLES: Readonly<Record<DateTimeStyle, Intl.DateTimeFormatOptions>> = {
  dateTime: { dateStyle: "medium", timeStyle: "short" },
  date: { dateStyle: "medium" },
  time: { timeStyle: "short" },
};

/** A formatter in the display time zone: "Oct 27, 2026, 9:05 AM" for `en`. */
export function dateTimeFormat(locale: string, style: DateTimeStyle = "dateTime") {
  return new Intl.DateTimeFormat(locale, { ...STYLES[style], timeZone: DISPLAY_TIME_ZONE });
}

/** The visible text of an ISO timestamp; an unparsable value is returned unchanged. */
export function formatDateTime(
  iso: string,
  locale: string,
  style: DateTimeStyle = "dateTime",
): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return dateTimeFormat(locale, style).format(date);
}

/** The formatter for the current locale, memoised per locale and style. */
export function useDateTimeFormat(style: DateTimeStyle = "dateTime"): Intl.DateTimeFormat {
  const locale = useLocale();
  return useMemo(() => dateTimeFormat(locale, style), [locale, style]);
}

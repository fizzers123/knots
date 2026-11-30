import type { Locale, Translate } from "../i18n";

/** Dates are shown in the bank's time zone, so every reader sees the same day. */
export const DISPLAY_TIME_ZONE = "Europe/Zurich";

export function formatDate(iso: string, locale: Locale): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(locale, {
    dateStyle: "medium",
    timeZone: DISPLAY_TIME_ZONE,
  }).format(date);
}

export function formatDateTime(iso: string, locale: Locale): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(locale, {
    dateStyle: "medium",
    timeStyle: "short",
    timeZone: DISPLAY_TIME_ZONE,
  }).format(date);
}

/** Attribute values are API data: rendered as text, never as HTML. */
export function formatValue(value: unknown, locale: Locale, t: Translate): string {
  if (value === null || value === undefined || value === "") return t("entities.value.empty");
  if (typeof value === "boolean") return t(value ? "entities.value.true" : "entities.value.false");
  if (typeof value === "number") return new Intl.NumberFormat(locale).format(value);
  if (typeof value === "string") return value;
  if (Array.isArray(value) && value.every((item) => typeof item !== "object" || item === null)) {
    return value.map((item) => formatValue(item, locale, t)).join(", ");
  }
  return JSON.stringify(value);
}

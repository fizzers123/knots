import type { MessageParams } from "../i18n";

/**
 * A field error of the portal forms, as a catalog key. The server checks everything again
 * (KN-015); the browser's checks only spare the requester a round trip and keep a body the
 * contract rejects from leaving the browser.
 */
export interface FieldError {
  key: string;
  params?: MessageParams;
}

export type FieldErrors<F extends string> = Partial<Record<F, FieldError>>;

/** The justification and the report description: the only free text (ADR 0012). */
export const FREE_TEXT_MAX = 2000;
/** The API refuses more lines than this (`vibesoar_api.portal.text`). */
export const FREE_TEXT_MAX_LINES = 60;

const DAY_MS = 24 * 60 * 60 * 1000;

/** `yyyy-mm-dd` of a local date. */
export function localDate(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

/** The local date `days` after `date`. */
export function addDays(date: Date, days: number): Date {
  const next = new Date(date);
  next.setDate(next.getDate() + days);
  return next;
}

/** The local date `months` after `date`. */
export function addMonths(date: Date, months: number): Date {
  const next = new Date(date);
  next.setMonth(next.getMonth() + months);
  return next;
}

/** True for a well-formed `yyyy-mm-dd` that is a real calendar day. */
export function isDate(value: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00`);
  return !Number.isNaN(parsed.getTime()) && localDate(parsed) === value;
}

/** True for a well-formed `hh:mm`. */
export function isTime(value: string): boolean {
  return /^([01]\d|2[0-3]):[0-5]\d$/.test(value);
}

/** The start of a local day as an ISO timestamp. */
export function startOfDayIso(date: string): string {
  return new Date(`${date}T00:00:00`).toISOString();
}

/** The end of a local day as an ISO timestamp. */
export function endOfDayIso(date: string): string {
  return new Date(`${date}T23:59:59`).toISOString();
}

/** A local date and time as an ISO timestamp. */
export function localDateTimeIso(date: string, time: string): string {
  return new Date(`${date}T${time}:00`).toISOString();
}

/** Whole days from `from` to `to` (local dates). */
export function daysBetween(from: string, to: string): number {
  return Math.round(
    (new Date(`${to}T12:00:00`).getTime() - new Date(`${from}T12:00:00`).getTime()) / DAY_MS,
  );
}

/** The free-text rules the client can check: required, length and lines. */
export function checkFreeText(value: string): FieldError | undefined {
  if (value.trim() === "") return { key: "portal.error.textRequired" };
  if (value.length > FREE_TEXT_MAX) {
    return { key: "portal.error.textTooLong", params: { max: FREE_TEXT_MAX } };
  }
  if (value.split(/\r\n|\r|\n/).length > FREE_TEXT_MAX_LINES) {
    return { key: "portal.error.tooManyLines", params: { max: FREE_TEXT_MAX_LINES } };
  }
  return undefined;
}

export function hasErrors<F extends string>(errors: FieldErrors<F>): boolean {
  return Object.keys(errors).length > 0;
}

const MINUTE = 60_000;
export const DAY = 24 * 60 * MINUTE;
/** The inputs have whole minutes, the clock does not. */
const CLOCK_SLACK_MS = MINUTE;

/** `MAX_RECORDED_DAYS` in vibesoar_contracts.content_tests. */
export const MAX_RECORDED_DAYS = 7;
/** `MAX_RETENTION_DAYS` in vibesoar_contracts.layers: no window reaches further back. */
export const MAX_RETENTION_DAYS = 90;

function pad(value: number): string {
  return String(value).padStart(2, "0");
}

/** A date as the value of `<input type="datetime-local">` in the browser's time zone. */
export function toLocalInput(date: Date): string {
  return `${String(date.getFullYear())}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(
    date.getHours(),
  )}:${pad(date.getMinutes())}`;
}

const LOCAL_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?$/;

/** The value of a `datetime-local` input as an ISO instant, or `undefined` if invalid. */
export function fromLocalInput(value: string): string | undefined {
  if (!LOCAL_RE.test(value)) return undefined;
  const time = new Date(value).getTime();
  return Number.isFinite(time) ? new Date(time).toISOString() : undefined;
}

/** The default window: the last `hours` hours up to now, on whole minutes. */
export function defaultWindow(now: Date, hours = 24): { from: string; to: string } {
  const end = new Date(Math.floor(now.getTime() / MINUTE) * MINUTE);
  return {
    from: toLocalInput(new Date(end.getTime() - hours * 60 * MINUTE)),
    to: toLocalInput(end),
  };
}

export type WindowProblem = "invalid" | "order" | "future" | "tooOld" | "tooLong";

export interface WindowRules {
  /** How far back the window may start, in days. */
  backDays: number;
  /** The longest window, in days. */
  maxDays: number;
}

/**
 * What is wrong with the window from `from` to `to` (inputs' values) at `now`. A window of
 * recorded Bronze batches (LY-021) serves the recorded shadow run (at most 7 days, within the
 * last 7 days, LAYERS L8) and reprocessing (within retention, L9); the API checks every
 * window again.
 */
export function windowProblem(
  from: string,
  to: string,
  now: Date,
  rules: WindowRules,
): WindowProblem | undefined {
  const start = fromLocalInput(from);
  const end = fromLocalInput(to);
  if (start === undefined || end === undefined) return "invalid";
  const startMs = Date.parse(start);
  const endMs = Date.parse(end);
  if (endMs <= startMs) return "order";
  if (endMs > now.getTime() + CLOCK_SLACK_MS) return "future";
  if (startMs < now.getTime() - rules.backDays * DAY) return "tooOld";
  if (endMs - startMs > rules.maxDays * DAY) return "tooLong";
  return undefined;
}

/** The window as the API takes it (`RecordedWindow`); the end is capped at `now`. */
export function apiWindow(from: string, to: string, now: Date): { from: string; to: string } {
  const start = fromLocalInput(from) ?? now.toISOString();
  const end = fromLocalInput(to) ?? now.toISOString();
  const capped = Math.min(Date.parse(end), now.getTime());
  return { from: start, to: new Date(capped).toISOString() };
}

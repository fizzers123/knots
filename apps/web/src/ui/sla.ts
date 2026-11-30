import type { Translate } from "../i18n";

export type SlaClockState = "none" | "met" | "running" | "at_risk" | "breached";

/** An open clock due within this many minutes is at risk (as `queues/sla.ts`). */
export const DEFAULT_AT_RISK_MINUTES = 60;

export interface SlaClockInput {
  /** ISO time the clock is due; absent for "no SLA". */
  dueAt?: string | null;
  /** ISO time the clock was met, if it was. */
  metAt?: string | null;
  /** The API's own verdict: a clock it marks breached is breached whatever the time. */
  breached?: boolean | null;
  now: number;
  atRiskMinutes?: number;
}

/**
 * The state and the short text of an SLA clock, as the queue and Home show it: "0 h 42",
 * "5 h 05", "2 d", "−1 h 10", "met". Pure, so pages and tests share it.
 */
export function slaClockState({
  dueAt,
  metAt,
  breached,
  now,
  atRiskMinutes = DEFAULT_AT_RISK_MINUTES,
}: SlaClockInput): SlaClockState {
  if (dueAt === undefined || dueAt === null) return metAt == null ? "none" : "met";
  const due = Date.parse(dueAt);
  if (metAt != null) return breached === true || Date.parse(metAt) > due ? "breached" : "met";
  if (breached === true || due < now) return "breached";
  return due - now <= atRiskMinutes * 60_000 ? "at_risk" : "running";
}

/** "0 h 42", "5 h 05" under a day, "2 d" from a day on; always positive. */
export function formatSlaSpan(ms: number, t: Translate): string {
  const minutes = Math.floor(Math.abs(ms) / 60_000);
  if (minutes >= 24 * 60) return t("ui.sla.days", { days: Math.floor(minutes / (24 * 60)) });
  return t("ui.sla.hoursMinutes", {
    hours: String(Math.floor(minutes / 60)),
    minutes: String(minutes % 60).padStart(2, "0"),
  });
}

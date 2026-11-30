import type { Ticket } from "./queries";

export type SlaClock = NonNullable<Ticket["sla"]>[number];
export type SlaStatus = "breached" | "at_risk" | "on_track" | "met" | "none";

export interface SlaSummary {
  status: SlaStatus;
  /** The clock the badge is about (absent for "met" and "none"). */
  clock?: SlaClock;
  /** Whole minutes until `clock.dueAt`, for "at_risk" and "on_track". */
  minutesLeft?: number;
}

/** An open clock due within this many minutes is shown as at risk. */
export const AT_RISK_MINUTES = 60;

const due = (clock: SlaClock): number => Date.parse(clock.dueAt);
const byDue = (a: SlaClock, b: SlaClock): number => due(a) - due(b);

function isBreached(clock: SlaClock, now: number): boolean {
  if (clock.breached === true) return true;
  const met = clock.metAt ?? null;
  return met === null ? due(clock) < now : Date.parse(met) > due(clock);
}

/** Breached beats open, open beats met; within a status the earliest due clock wins. */
export function summariseSla(clocks: readonly SlaClock[] | undefined, now: number): SlaSummary {
  if (clocks === undefined || clocks.length === 0) return { status: "none" };
  const breached = clocks.filter((clock) => isBreached(clock, now)).sort(byDue)[0];
  if (breached !== undefined) return { status: "breached", clock: breached };
  const open = clocks.filter((clock) => (clock.metAt ?? null) === null).sort(byDue)[0];
  if (open !== undefined) {
    const minutesLeft = Math.max(0, Math.floor((due(open) - now) / 60_000));
    return {
      status: minutesLeft <= AT_RISK_MINUTES ? "at_risk" : "on_track",
      clock: open,
      minutesLeft,
    };
  }
  return { status: "met" };
}

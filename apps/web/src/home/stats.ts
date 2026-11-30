import type { QueueTicket } from "./queries";

type Clock = NonNullable<QueueTicket["sla"]>[number];

/** An open SLA clock due within this many minutes is at risk (as in the queue view). */
export const AT_RISK_MINUTES = 60;

const isOpen = (clock: Clock): boolean => (clock.metAt ?? null) === null;

function sameLocalDay(iso: string, now: Date): boolean {
  const date = new Date(iso);
  return (
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate()
  );
}

/** Its due date, or one of its open SLA clocks, falls on today's date (local time). */
export function isDueToday(ticket: QueueTicket, now: Date): boolean {
  const dueAt = ticket.dueAt ?? null;
  if (dueAt !== null && sameLocalDay(dueAt, now)) return true;
  return (ticket.sla ?? []).some((clock) => isOpen(clock) && sameLocalDay(clock.dueAt, now));
}

/** An open SLA clock is breached or due within `AT_RISK_MINUTES`. */
export function isSlaAtRisk(ticket: QueueTicket, now: Date): boolean {
  const limit = now.getTime() + AT_RISK_MINUTES * 60_000;
  return (ticket.sla ?? []).some(
    (clock) => isOpen(clock) && (clock.breached === true || Date.parse(clock.dueAt) <= limit),
  );
}

export interface HomeCounts {
  dueToday: number;
  slaAtRisk: number;
}

/** Counts for the home page, computed from the caller's assigned work items. */
export function homeCounts(tickets: readonly QueueTicket[], now: Date): HomeCounts {
  return {
    dueToday: tickets.filter((ticket) => isDueToday(ticket, now)).length,
    slaAtRisk: tickets.filter((ticket) => isSlaAtRisk(ticket, now)).length,
  };
}

/** Sources not in state `ok` need attention (degraded, down or circuit open). */
export function sourcesNeedingAttention(states: readonly string[]): number {
  return states.filter((state) => state !== "ok").length;
}

/**
 * The clock a list shows for a work item: the open clock due first, else the clock met
 * last; undefined without clocks.
 */
export function shownClock(ticket: QueueTicket): Clock | undefined {
  const clocks = ticket.sla ?? [];
  const open = clocks.filter(isOpen).sort((a, b) => Date.parse(a.dueAt) - Date.parse(b.dueAt));
  if (open[0] !== undefined) return open[0];
  return [...clocks].sort(
    (a, b) => Date.parse(b.metAt ?? b.dueAt) - Date.parse(a.metAt ?? a.dueAt),
  )[0];
}

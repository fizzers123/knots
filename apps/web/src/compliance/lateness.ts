import { useCallback, useState } from "react";

export interface LatenessDeadline {
  dueAt?: string | null | undefined;
  metAt?: string | null | undefined;
  kind?: "statutory" | "target" | null | undefined;
}

export const DELAY_REASON_REQUIRED = "delay_reason_required";
export const DELAY_REASON_MAX = 2000;

/**
 * When a submission needs the reasons for the delay (ADR 0028 PD5, AN-051): the server's
 * rule (`vibesoar_api.compliance.service.is_late`), for every regime. The server decides
 * (`422 delay_reason_required`); the form asks before it, from the time the person entered
 * and the due time the server computed, never from this browser's clock, and keeps asking
 * once the server did (`useDelayReason`).
 *
 * A submission at `submittedAt` for `deadline` is late: a statutory (legal) deadline whose
 * due time it is after. At the due instant itself it is on time. A rule an earlier
 * submission met in time, a bank target and a rule without a due time yet never need
 * reasons.
 */
export function needsDelayReason(
  deadline: LatenessDeadline | undefined,
  submittedAt: string,
): boolean {
  if (deadline === undefined || deadline.dueAt == null || deadline.kind === "target") {
    return false;
  }
  const due = Date.parse(deadline.dueAt);
  const at = Date.parse(submittedAt);
  if (Number.isNaN(due) || Number.isNaN(at)) return false;
  if (deadline.metAt != null && Date.parse(deadline.metAt) <= due) return false;
  return at > due;
}

/** A reason of whitespace only counts as none, as on the server. */
export function delayReasonGiven(reason: string): boolean {
  return reason.trim() !== "";
}

/**
 * The rules the server asked the reasons for (`422 delay_reason_required`). The ask
 * stays for the rule until the form closes: the field never disappears because the
 * cached due time or this browser's clock disagrees with the server.
 */
export function useDelayReason(): {
  askedFor: (ruleId: string) => boolean;
  serverAsked: (ruleId: string) => void;
} {
  const [asked, setAsked] = useState<ReadonlySet<string>>(() => new Set());
  const askedFor = useCallback((ruleId: string) => asked.has(ruleId), [asked]);
  const serverAsked = useCallback((ruleId: string) => {
    setAsked((current) => (current.has(ruleId) ? current : new Set([...current, ruleId])));
  }, []);
  return { askedFor, serverAsked };
}

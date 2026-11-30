import type { Translate } from "../i18n";
import { ruleName, type Obligation, type Regime } from "./queries";
import { formatRemaining, remaining } from "./time";

export const URGENT_MINUTES = 24 * 60;

export interface ReportingSummary {
  kind: "due" | "pending" | "none";
  text: string;
  urgent: boolean;
}

/**
 * One line about a work item's reporting duty, for the ticket header and the collapsed rail
 * card: the soonest open deadline of a regime that applies, else whether an assessment is
 * still open, else "not reportable". `urgent` (overdue or due within a day) is the only case
 * the header shows a chip and the rail opens the card by itself.
 */
export function reportingSummary(
  obligations: readonly Obligation[],
  regimes: readonly Regime[] | undefined,
  now: number,
  t: Translate,
): ReportingSummary {
  const regime = (id: string) => regimes?.find((r) => r.id === id);
  const open = obligations
    .filter((o) => o.assessment.status === "applies")
    .flatMap((o) =>
      (o.deadlines ?? [])
        .filter((d) => d.metAt == null && d.dueAt != null && d.notRequired == null)
        .map((d) => ({ obligation: o, ruleId: d.ruleId, dueAt: d.dueAt ?? "" })),
    )
    .sort((a, b) => Date.parse(a.dueAt) - Date.parse(b.dueAt));
  const first = open[0];
  if (first !== undefined) {
    const r = regime(first.obligation.regimeId);
    const left = remaining(first.dueAt, now);
    return {
      kind: "due",
      text: t("compliance.summary.due", {
        authority: r?.authority ?? first.obligation.regimeId.toUpperCase(),
        rule: ruleName(r, first.ruleId),
        left: formatRemaining(left, t),
      }),
      urgent: left.overdue || left.totalMinutes < URGENT_MINUTES,
    };
  }
  const pending = obligations.filter((o) => o.assessment.status === "pending").length;
  if (pending > 0) {
    return {
      kind: "pending",
      text: t("compliance.summary.pending", { count: pending }),
      urgent: false,
    };
  }
  const applies = obligations.some((o) => o.assessment.status === "applies");
  return {
    kind: "none",
    text: t(applies ? "compliance.summary.done" : "compliance.summary.none"),
    urgent: false,
  };
}

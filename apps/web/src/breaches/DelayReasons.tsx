import { useQuery } from "@tanstack/react-query";
import { useId, useState, type FormEvent } from "react";

import { DateTime, UserRef } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { isMasked } from "../ticket/masked";
import type { Ticket } from "../ticket/types";
import { Button, Chip } from "../ui";
import { discoveryQueryOptions, useGiveDelayReason, type LateSubmission, type Regime } from "./api";
import styles from "./Breaches.module.css";
import { delayReasonProblem, MAX_DELAY_REASON, MIN_DELAY_REASON, ruleName } from "./model";
import { PlainText, Refusal } from "./parts";

/**
 * The submissions a correction of awareness made late after they were sent (AN-081): a
 * submission sent on time carries no reasons for a delay; once an approved correction (or a
 * compliance version with a shorter rule) puts its legal due time before it, the DPO team
 * gives the reasons afterwards. The submission stays as sent; each reason is a record of its
 * own, bound to the due time shown here, never replaced. "Late, reason missing" is the API's
 * state, computed from the clocks; closing the breach waits for it (`delay_reason_missing`).
 * Free text is shown as text; a reason is shown masked when the API names
 * `lateSubmissions.reasons.reason` in `maskedFields` (AN-079), never by its value.
 */
export function LateSubmissions({
  ticket,
  regimes,
  works,
}: {
  ticket: Ticket;
  regimes: readonly Regime[] | undefined;
  works: boolean;
}) {
  const t = useT();
  const discovery = useQuery(discoveryQueryOptions(ticket.id));
  const late = discovery.data?.lateSubmissions ?? [];
  const masked = isMasked(discovery.data, "lateSubmissions.reasons.reason");
  if (late.length === 0) return null;
  return (
    <div data-testid="breach-late-submissions">
      <p className={shared.muted}>{t("breaches.lateReason.intro")}</p>
      <ul className={styles.records} aria-label={t("breaches.lateReason.list")}>
        {late.map((submission) => (
          <li key={submission.submissionId} data-submission={submission.submissionId}>
            <LateLine
              ticketId={ticket.id}
              submission={submission}
              regime={regimes?.find((r) => r.id === submission.regimeId)}
              works={works}
              masked={masked}
            />
          </li>
        ))}
      </ul>
    </div>
  );
}

function LateLine({
  ticketId,
  submission,
  regime,
  works,
  masked,
}: {
  ticketId: string;
  submission: LateSubmission;
  regime: Regime | undefined;
  works: boolean;
  masked: boolean;
}) {
  const t = useT();
  const reasons = submission.reasons ?? [];
  return (
    <>
      <p>
        <strong>{ruleName(regime, submission.ruleId)}</strong>{" "}
        <span className={shared.muted}>{regime?.name ?? submission.regimeId}</span>{" "}
        {submission.reasonMissing ? (
          <Chip tone="danger">{t("breaches.lateReason.missing")}</Chip>
        ) : submission.late ? (
          <Chip tone="warning">{t("breaches.lateReason.given")}</Chip>
        ) : (
          <Chip tone="neutral">{t("breaches.lateReason.onTime")}</Chip>
        )}
      </p>
      <p className={shared.muted}>
        {t("breaches.lateReason.sent")} <DateTime iso={submission.submittedAt} /> ·{" "}
        {t("breaches.clock.due")} <DateTime iso={submission.dueAt} />
      </p>
      {reasons.length > 0 ? (
        <ul className={shared.list} aria-label={t("breaches.lateReason.reasons")}>
          {reasons.map((r) => (
            <li key={r.id} data-testid="delay-reason">
              <PlainText value={r.reason} masked={masked} />{" "}
              <span className={shared.muted}>
                · {t("breaches.lateReason.forDue")} <DateTime iso={r.dueAt} /> ·{" "}
                <UserRef userId={r.givenBy} /> <DateTime iso={r.givenAt} />
              </span>
            </li>
          ))}
        </ul>
      ) : null}
      {works && submission.reasonMissing ? (
        <ReasonForm ticketId={ticketId} submission={submission} />
      ) : null}
    </>
  );
}

function ReasonForm({ ticketId, submission }: { ticketId: string; submission: LateSubmission }) {
  const t = useT();
  const id = useId();
  const give = useGiveDelayReason(ticketId);
  const [reason, setReason] = useState("");
  const [problem, setProblem] = useState<string | null>(null);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    const found = delayReasonProblem(reason);
    if (found !== null) return setProblem(t(`breaches.lateReason.problem.${found}`));
    give.mutate(
      { submissionId: submission.submissionId, dueAt: submission.dueAt, reason: reason.trim() },
      { onSuccess: () => setReason("") },
    );
  };

  return (
    <form className={shared.form} onSubmit={submit} aria-label={t("breaches.lateReason.give")}>
      <label>
        <span className={shared.label}>{t("breaches.submission.delayReason")}</span>
        <textarea
          className={shared.textarea}
          rows={3}
          maxLength={MAX_DELAY_REASON}
          value={reason}
          aria-describedby={`${id}-hint`}
          onChange={(e) => setReason(e.target.value)}
        />
      </label>
      <span id={`${id}-hint`} className={shared.hint}>
        {t("breaches.lateReason.hint", { count: MIN_DELAY_REASON })}
      </span>
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      {give.isError ? <Refusal error={give.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" variant="primary" disabled={give.isPending}>
          {give.isPending ? t("breaches.saving") : t("breaches.lateReason.give")}
        </Button>
      </div>
    </form>
  );
}

import { useQuery } from "@tanstack/react-query";
import { useId, useState, type FormEvent } from "react";

import {
  DateTime,
  DueClock,
  fromLocalInputValue,
  Heading,
  toLocalInputValue,
  UserRef,
  useNow,
} from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { isMetLate, MetLate, NotRequired } from "../compliance";
import { DELAY_REASON_REQUIRED, delayReasonGiven, useDelayReason } from "../compliance/lateness";
import { ApiError } from "../shell/api";
import { isMasked } from "../ticket/masked";
import type { Ticket } from "../ticket/types";
import { Button, Chip } from "../ui";
import {
  obligationsQueryOptions,
  regimesQueryOptions,
  useRecordSubmission,
  type Obligation,
  type Regime,
} from "./api";
import styles from "./Breaches.module.css";
import { LateSubmissions } from "./DelayReasons";
import { needsDelayReason, ruleName } from "./model";
import { KindLabel, PlainText, Refusal } from "./parts";

const REFERENCE_MAX = 200;
const DELAY_MAX = 2000;

/**
 * The clocks per regime of a breach (AN-014, ADR 0028 PD5): every deadline with its kind,
 * "Legal deadline" (statutory, the law's number) or "Bank target" (the bank's reading of
 * "as quickly as possible" or "without undue delay"), never the same words; the submissions
 * recorded; and the submission dialog, which asks for the reasons for the delay when a
 * statutory deadline has passed (GDPR Art. 33(1); `422 delay_reason_required`). KNOTS never
 * submits: the person records what they submitted on the authority's own channel. Below the
 * clocks, the submissions a correction of awareness made late after they were sent, with the
 * form for the reasons of their delay (AN-081, `DelayReasons`).
 */
export function ClocksSection({ ticket, works }: { ticket: Ticket; works: boolean }) {
  const t = useT();
  const titleId = useId();
  const now = useNow(15_000);
  const obligations = useQuery(obligationsQueryOptions(ticket.id));
  const regimes = useQuery(regimesQueryOptions);
  return (
    <section className={styles.section} aria-labelledby={titleId} data-testid="breach-clocks">
      <Heading level={3} id={titleId}>
        {t("breaches.clock.title")}
      </Heading>
      <p className={shared.muted}>{t("breaches.clock.intro")}</p>
      {obligations.isPending ? (
        <p role="status" className={shared.muted}>
          {t("common.loading")}
        </p>
      ) : obligations.isError ? (
        <Refusal error={obligations.error} />
      ) : obligations.data.length === 0 ? (
        <p>{t("breaches.clock.noRegime")}</p>
      ) : (
        <ul className={styles.records}>
          {obligations.data.map((obligation) => (
            <li key={obligation.regimeId} className={shared.row} data-regime={obligation.regimeId}>
              <RegimeClocks
                obligation={obligation}
                regime={regimes.data?.find((r) => r.id === obligation.regimeId)}
                now={now}
                works={works && ticket.state !== "closed"}
              />
            </li>
          ))}
        </ul>
      )}
      <LateSubmissions ticket={ticket} regimes={regimes.data} works={works} />
    </section>
  );
}

function RegimeClocks({
  obligation,
  regime,
  now,
  works,
}: {
  obligation: Obligation;
  regime: Regime | undefined;
  now: number;
  works: boolean;
}) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const status = obligation.assessment.status;
  const deadlines = obligation.deadlines ?? [];
  const submissions = obligation.submissions ?? [];
  return (
    <>
      <p className={shared.clockLine}>
        <strong>{regime?.name ?? obligation.regimeId}</strong>
        {regime === undefined ? null : <span className={shared.muted}>{regime.authority}</span>}
        <Chip tone={status === "applies" ? "warning" : "neutral"}>
          {t(`breaches.obligation.${status}`)}
        </Chip>
      </p>
      {deadlines.length === 0 ? (
        <p className={shared.muted}>{t("breaches.clock.noDeadlines")}</p>
      ) : (
        <ul
          className={styles.deadlines}
          aria-label={t("breaches.clock.deadlinesOf", {
            regime: regime?.name ?? obligation.regimeId,
          })}
        >
          {deadlines.map((deadline) => (
            <li key={deadline.ruleId} className={styles.deadline} data-rule={deadline.ruleId}>
              <span>{ruleName(regime, deadline.ruleId)}</span>
              <KindLabel deadline={deadline} />
              {deadline.dueAt == null ? (
                <span className={shared.muted}>{t("breaches.clock.noAnchor")}</span>
              ) : (
                <>
                  <span>
                    {t("breaches.clock.due")} <DateTime iso={deadline.dueAt} />
                  </span>
                  {deadline.notRequired != null ? (
                    <NotRequired
                      dispensation={deadline.notRequired}
                      timeMasked={isMasked(obligation, "deadlines.notRequired.decidedAt")}
                    />
                  ) : deadline.metAt == null ? (
                    <DueClock dueAt={deadline.dueAt} now={now} warnWithinDays={0.5} />
                  ) : (
                    <span>
                      {t("breaches.clock.met")} <DateTime iso={deadline.metAt} />
                      {isMetLate(deadline) ? (
                        <>
                          {" "}
                          <MetLate />
                        </>
                      ) : null}
                    </span>
                  )}
                </>
              )}
            </li>
          ))}
        </ul>
      )}
      {submissions.length > 0 ? (
        <ul className={shared.list} aria-label={t("breaches.submission.list")}>
          {submissions.map((s) => (
            <li key={s.id}>
              {t("breaches.submission.line", { rule: ruleName(regime, s.ruleId) })}{" "}
              <DateTime iso={s.submittedAt} /> · <UserRef userId={s.submittedBy} /> ·{" "}
              {t("breaches.submission.reference")} {s.authorityReference}
              {s.delayReason == null ? null : (
                <>
                  {" "}
                  · {t("breaches.submission.delayReason")}{" "}
                  <PlainText
                    value={s.delayReason}
                    masked={isMasked(obligation, "submissions.delayReason")}
                  />
                </>
              )}
            </li>
          ))}
        </ul>
      ) : null}
      {works && status === "applies" && !open ? (
        <Button size="small" onClick={() => setOpen(true)}>
          {t("breaches.submission.record")}
        </Button>
      ) : null}
      {works && status === "applies" && open ? (
        <SubmissionDialog obligation={obligation} regime={regime} onClose={() => setOpen(false)} />
      ) : null}
    </>
  );
}

/**
 * The submission dialog. The reasons for a delay are asked from the time entered and the
 * server's due time (AN-051); once the server asked for the rule (422
 * delay_reason_required), the field stays for it.
 */
function SubmissionDialog({
  obligation,
  regime,
  onClose,
}: {
  obligation: Obligation;
  regime: Regime | undefined;
  onClose: () => void;
}) {
  const t = useT();
  const id = useId();
  const record = useRecordSubmission(obligation.ticketId);
  const deadlines = obligation.deadlines ?? [];
  const firstOpen = deadlines.find((d) => d.metAt == null)?.ruleId ?? deadlines[0]?.ruleId ?? "";
  const [ruleId, setRuleId] = useState(firstOpen);
  const [submittedAt, setSubmittedAt] = useState(() => toLocalInputValue(Date.now()));
  const [reference, setReference] = useState("");
  const [delayReason, setDelayReason] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const delay = useDelayReason();
  const at = fromLocalInputValue(submittedAt);
  const deadline = deadlines.find((d) => d.ruleId === ruleId);
  const late = at !== undefined && needsDelayReason(deadline, at);
  const askReason = late || delay.askedFor(ruleId);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    if (ruleId === "") return setProblem(t("breaches.submission.ruleRequired"));
    if (at === undefined) return setProblem(t("breaches.submission.timeRequired"));
    if (reference.trim() === "" || /[\r\n]/.test(reference)) {
      return setProblem(t("breaches.submission.referenceRequired"));
    }
    if (askReason && !delayReasonGiven(delayReason)) {
      return setProblem(t("breaches.submission.delayRequired"));
    }
    record.mutate(
      {
        regimeId: obligation.regimeId,
        body: {
          ruleId,
          submittedAt: at,
          authorityReference: reference.trim(),
          ...(askReason ? { delayReason: delayReason.trim() } : {}),
        },
      },
      {
        onSuccess: onClose,
        onError: (error) => {
          if (error instanceof ApiError && error.reason === DELAY_REASON_REQUIRED) {
            delay.serverAsked(ruleId);
          }
        },
      },
    );
  };

  return (
    <form
      className={shared.form}
      onSubmit={submit}
      role="dialog"
      aria-label={t("breaches.submission.title", { regime: regime?.name ?? obligation.regimeId })}
    >
      <p className={shared.muted}>{t("breaches.submission.intro")}</p>
      <div className={shared.grid}>
        <label>
          <span className={shared.label}>{t("breaches.submission.rule")}</span>
          <select
            className={shared.select}
            value={ruleId}
            onChange={(e) => setRuleId(e.target.value)}
          >
            {deadlines.map((d) => (
              <option key={d.ruleId} value={d.ruleId}>
                {ruleName(regime, d.ruleId)}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span className={shared.label}>{t("breaches.submission.at")}</span>
          <input
            className={shared.input}
            type="datetime-local"
            value={submittedAt}
            onChange={(e) => setSubmittedAt(e.target.value)}
          />
        </label>
        <label>
          <span className={shared.label}>{t("breaches.submission.reference")}</span>
          <input
            className={shared.input}
            maxLength={REFERENCE_MAX}
            value={reference}
            onChange={(e) => setReference(e.target.value)}
          />
        </label>
      </div>
      {askReason ? (
        <div>
          <label>
            <span className={shared.label}>{t("breaches.submission.delayReason")}</span>
            <textarea
              className={shared.textarea}
              rows={3}
              maxLength={DELAY_MAX}
              value={delayReason}
              aria-describedby={`${id}-late`}
              onChange={(e) => setDelayReason(e.target.value)}
            />
          </label>
          <span id={`${id}-late`} className={shared.hint}>
            {t("breaches.submission.lateHint")}
          </span>
        </div>
      ) : null}
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      {record.isError ? <Refusal error={record.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" variant="primary" disabled={record.isPending}>
          {record.isPending ? t("breaches.saving") : t("breaches.submission.submit")}
        </Button>
        <Button onClick={onClose}>{t("breaches.cancel")}</Button>
      </div>
    </form>
  );
}

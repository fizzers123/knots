import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  createReportDraft,
  createReportSubmission,
  decideReportingAssessment,
  getMe,
  schemas,
  type AssessmentDecision,
  type SubmissionCreate,
} from "@vibesoar/contracts-ts";
import { useId, useRef, useState, type FormEvent } from "react";

import { visuallyHidden } from "../styles/classes";
import { useT } from "../i18n";
import { ApiError, callApi } from "../shell/api";
import { isMasked } from "../ticket/masked";
import styles from "./Compliance.module.css";
import { isMetLate, MetLate, NotRequired } from "./notRequired";
import { copyText, type CopyResult } from "./copy";
import {
  DELAY_REASON_MAX,
  DELAY_REASON_REQUIRED,
  delayReasonGiven,
  needsDelayReason,
  useDelayReason,
} from "./lateness";
import {
  Countdown,
  DateTime,
  DeadlineKindLabel,
  Disclaimer,
  EvidenceRef,
  Heading,
  LoadError,
  Loading,
  MetAt,
} from "./parts";
import {
  complianceKeys,
  obligationsQueryOptions,
  regimesQueryOptions,
  ruleName,
  storeObligation,
  type Obligation,
  type Regime,
} from "./queries";
import { fromLocalInputValue, toLocalInputValue, useNow } from "./time";

export interface ReportingCardProps {
  ticketId: string;
  /** Level of the card's heading; nested headings follow. Default 2. */
  headingLevel?: 2 | 3 | 4;
  /**
   * One row per regime (status and the next deadline); the assessment, deadlines, draft
   * and submissions open on demand. The ticket's rail uses it.
   */
  compact?: boolean;
  /** The surrounding card shows the title already: keep it for screen readers only. */
  hideTitle?: boolean;
}

/**
 * Reporting card for the ticket view (VS-032 embeds it): one block per regime with the
 * assessment (suggestion and human decision), the deadlines with countdown, a draft
 * editor with copy, and "mark as submitted". Decision support, not legal advice.
 */
export function ReportingCard({
  ticketId,
  headingLevel = 2,
  compact = false,
  hideTitle = false,
}: ReportingCardProps) {
  const t = useT();
  const titleId = useId();
  const obligations = useQuery(obligationsQueryOptions(ticketId));
  const regimes = useQuery(regimesQueryOptions);
  const now = useNow();
  const regimeById = new Map((regimes.data ?? []).map((regime) => [regime.id, regime]));
  return (
    <section className={styles.reportingCard} aria-labelledby={titleId}>
      {hideTitle ? (
        <span id={titleId} className={visuallyHidden}>
          {t("compliance.card.title")}
        </span>
      ) : (
        <Heading level={headingLevel} id={titleId}>
          {t("compliance.card.title")}
        </Heading>
      )}
      <Disclaimer />
      {obligations.isPending ? <Loading /> : null}
      {obligations.isError ? (
        obligations.error instanceof ApiError &&
        (obligations.error.status === 403 || obligations.error.status === 404) ? (
          <p className={styles.muted}>{t("compliance.card.notForRole")}</p>
        ) : (
          <LoadError onRetry={() => void obligations.refetch()} />
        )
      ) : null}
      {obligations.data?.length === 0 ? (
        <p className={styles.muted}>{t("compliance.card.empty")}</p>
      ) : null}
      {obligations.data?.map((obligation) => (
        <ObligationBlock
          key={obligation.regimeId}
          obligation={obligation}
          regime={regimeById.get(obligation.regimeId)}
          level={headingLevel + 1}
          now={now}
          compact={compact}
        />
      ))}
    </section>
  );
}

interface BlockProps {
  obligation: Obligation;
  regime: Regime | undefined;
  level: number;
  now: number;
}

function ObligationBlock({
  obligation,
  regime,
  level,
  now,
  compact,
}: BlockProps & { compact: boolean }) {
  const t = useT();
  const titleId = useId();
  const detailsId = useId();
  const [expanded, setExpanded] = useState(!compact);
  const status = obligation.assessment.status;
  const next = (obligation.deadlines ?? []).find(
    (d) => d.metAt == null && d.dueAt !== null && d.notRequired == null,
  );
  return (
    <article className={styles.obligation} aria-labelledby={titleId} data-compact={compact}>
      <div className={styles.obligationHeader}>
        <Heading level={level} id={titleId}>
          {regime?.name ?? obligation.regimeId}
        </Heading>
        <span
          className={
            status === "applies"
              ? styles.badgeDanger
              : status === "pending"
                ? styles.badgeWarning
                : styles.badgeNeutral
          }
        >
          {t(`compliance.status.${status}`)}
        </span>
      </div>
      {compact ? (
        <div className={styles.obligationSummary}>
          {next?.dueAt == null ? (
            <span className={styles.muted}>{t("compliance.card.noOpenDeadline")}</span>
          ) : (
            <span>
              {ruleName(regime, next.ruleId)} <DeadlineKindLabel kind={next.kind} />:{" "}
              <Countdown dueAt={next.dueAt} now={now} />
            </span>
          )}
          <button
            type="button"
            className={styles.textButton}
            aria-expanded={expanded}
            aria-controls={detailsId}
            onClick={() => setExpanded((value) => !value)}
          >
            {t(expanded ? "compliance.card.hideDetails" : "compliance.card.showDetails")}
          </button>
        </div>
      ) : null}
      <div id={detailsId} hidden={!expanded} className={styles.obligationDetails}>
        {regime !== undefined ? (
          <p className={styles.muted}>
            {t("compliance.card.authority", { authority: regime.authority })}
          </p>
        ) : null}
        <AssessmentBlock obligation={obligation} regime={regime} level={level + 1} />
        <DeadlinesBlock obligation={obligation} regime={regime} level={level + 1} now={now} />
        {status === "applies" ? (
          <>
            <DraftEditor obligation={obligation} regime={regime} level={level + 1} />
            <SubmissionsBlock obligation={obligation} regime={regime} level={level + 1} now={now} />
          </>
        ) : null}
      </div>
    </article>
  );
}

function criterionText(regime: Regime | undefined, id: string): string {
  return regime?.criteria.find((c) => c.id === id)?.description ?? id;
}

function AssessmentBlock({ obligation, regime, level }: Omit<BlockProps, "now">) {
  const t = useT();
  const { assessment } = obligation;
  const suggestion = assessment.suggestion ?? null;
  const [editing, setEditing] = useState(false);
  const [saved, setSaved] = useState(false);
  const decided = assessment.status !== "pending";
  return (
    <div className={styles.block}>
      <Heading level={level}>{t("compliance.assessment.title")}</Heading>
      <div className={styles.subBlock}>
        <p className={styles.label}>{t("compliance.assessment.suggestion")}</p>
        {suggestion === null ? (
          <p className={styles.muted}>{t("compliance.assessment.noSuggestion")}</p>
        ) : (
          <>
            <p>
              {t(
                suggestion.applies
                  ? "compliance.assessment.suggestsApplies"
                  : "compliance.assessment.suggestsNot",
              )}
            </p>
            {suggestion.criteriaMet.length > 0 ? (
              <ul className={styles.plainList} aria-label={t("compliance.assessment.criteria")}>
                {suggestion.criteriaMet.map((id) => (
                  <li key={id}>{criterionText(regime, id)}</li>
                ))}
              </ul>
            ) : null}
            {(suggestion.evidence ?? []).length > 0 ? (
              <ul className={styles.chips} aria-label={t("compliance.assessment.evidence")}>
                {(suggestion.evidence ?? []).map((link) => (
                  <li key={`${link.ref}/${link.label}`} className={styles.chip}>
                    <EvidenceRef label={link.label} refId={link.ref} />
                  </li>
                ))}
              </ul>
            ) : null}
          </>
        )}
      </div>
      <div className={styles.subBlock}>
        <p className={styles.label}>{t("compliance.assessment.decision")}</p>
        {decided ? (
          <>
            <p>{t(`compliance.status.${assessment.status}`)}</p>
            {assessment.decidedBy != null && assessment.decidedAt != null ? (
              <p className={styles.muted}>
                <DecidedBy user={assessment.decidedBy} iso={assessment.decidedAt} />
              </p>
            ) : null}
            {(assessment.criteriaMet ?? []).length > 0 ? (
              <ul className={styles.plainList} aria-label={t("compliance.assessment.criteria")}>
                {(assessment.criteriaMet ?? []).map((id) => (
                  <li key={id}>{criterionText(regime, id)}</li>
                ))}
              </ul>
            ) : null}
            {assessment.rationale !== undefined && assessment.rationale !== "" ? (
              <p className={styles.rationale}>{assessment.rationale}</p>
            ) : null}
          </>
        ) : (
          <p className={styles.muted}>{t("compliance.assessment.undecided")}</p>
        )}
        {saved && !editing ? (
          <p role="status" className={styles.success}>
            {t("compliance.assessment.saved")}
          </p>
        ) : null}
        {editing ? (
          <DecisionForm
            obligation={obligation}
            regime={regime}
            onDone={(didSave) => {
              setEditing(false);
              setSaved(didSave);
            }}
          />
        ) : (
          <button
            type="button"
            className={styles.button}
            onClick={() => {
              setSaved(false);
              setEditing(true);
            }}
          >
            {t(decided ? "compliance.assessment.change" : "compliance.assessment.decide")}
          </button>
        )}
      </div>
    </div>
  );
}

/** The caller's own display name for their login; other logins stay as they are. */
function useDisplayName(login: string): string {
  const me = useQuery({
    queryKey: ["me"],
    queryFn: ({ signal }) => callApi(getMe({ signal }), schemas.GetMeResponse),
  });
  return me.data?.user.id === login ? me.data.user.displayName : login;
}

function DecidedBy({ user: login, iso }: { user: string; iso: string }) {
  const t = useT();
  const user = useDisplayName(login);
  /** Split around this placeholder so the time keeps its <time> element. */
  const timeMarker = "\u0000";
  const [before, after] = t("compliance.assessment.decidedBy", { user, time: timeMarker }).split(
    timeMarker,
  );
  return (
    <>
      {before}
      <DateTime iso={iso} />
      {after}
    </>
  );
}

function DecisionForm({
  obligation,
  regime,
  onDone,
}: {
  obligation: Obligation;
  regime: Regime | undefined;
  onDone: (saved: boolean) => void;
}) {
  const t = useT();
  const queryClient = useQueryClient();
  const formId = useId();
  const { assessment } = obligation;
  const initialApplies =
    assessment.status === "pending"
      ? (assessment.suggestion?.applies ?? true)
      : assessment.status === "applies";
  const [applies, setApplies] = useState(initialApplies);
  const [criteria, setCriteria] = useState<string[]>(
    assessment.status === "pending"
      ? (assessment.suggestion?.criteriaMet ?? [])
      : (assessment.criteriaMet ?? []),
  );
  const [rationale, setRationale] = useState(assessment.rationale ?? "");
  const [invalid, setInvalid] = useState(false);
  const mutation = useMutation({
    mutationFn: (body: AssessmentDecision) =>
      callApi(
        decideReportingAssessment(obligation.ticketId, obligation.regimeId, body),
        schemas.DecideReportingAssessmentResponse,
      ),
    onSuccess: (updated) => {
      storeObligation(queryClient, updated);
      onDone(true);
    },
  });

  function submit(event: FormEvent) {
    event.preventDefault();
    const parsed = schemas.DecideReportingAssessmentBody.safeParse({
      applies,
      criteriaMet: applies ? criteria : [],
      rationale: rationale.trim(),
    });
    if (!parsed.success) {
      setInvalid(true);
      return;
    }
    setInvalid(false);
    const { criteriaMet = [], ...rest } = parsed.data;
    mutation.mutate({ ...rest, criteriaMet });
  }

  return (
    <form className={styles.form} onSubmit={submit} noValidate>
      <fieldset className={styles.fieldset}>
        <legend className={styles.legend}>{t("compliance.assessment.question")}</legend>
        <label className={styles.choice}>
          <input
            type="radio"
            name={`${formId}-applies`}
            checked={applies}
            onChange={() => setApplies(true)}
          />
          {t("compliance.assessment.yes")}
        </label>
        <label className={styles.choice}>
          <input
            type="radio"
            name={`${formId}-applies`}
            checked={!applies}
            onChange={() => setApplies(false)}
          />
          {t("compliance.assessment.no")}
        </label>
      </fieldset>
      {applies && regime !== undefined ? (
        <fieldset className={styles.fieldset}>
          <legend className={styles.legend}>{t("compliance.assessment.criteria")}</legend>
          {regime.criteria.map((criterion) => (
            <label key={criterion.id} className={styles.choice}>
              <input
                type="checkbox"
                checked={criteria.includes(criterion.id)}
                onChange={(event) =>
                  setCriteria((current) =>
                    event.target.checked
                      ? [...current, criterion.id]
                      : current.filter((id) => id !== criterion.id),
                  )
                }
              />
              {criterion.description}
            </label>
          ))}
        </fieldset>
      ) : null}
      <label className={styles.field} htmlFor={`${formId}-rationale`}>
        {t("compliance.assessment.rationale")}
      </label>
      <textarea
        id={`${formId}-rationale`}
        className={styles.textarea}
        rows={3}
        maxLength={20000}
        required
        aria-invalid={invalid}
        aria-describedby={invalid ? `${formId}-error` : undefined}
        value={rationale}
        onChange={(event) => setRationale(event.target.value)}
      />
      {invalid ? (
        <p id={`${formId}-error`} role="alert" className={styles.errorText}>
          {t("compliance.assessment.rationaleRequired")}
        </p>
      ) : null}
      {mutation.isError ? (
        <p role="alert" className={styles.errorText}>
          {t("compliance.assessment.failed")}
        </p>
      ) : null}
      <div className={styles.actions}>
        <button type="submit" className={styles.primary} disabled={mutation.isPending}>
          {t("compliance.assessment.save")}
        </button>
        <button type="button" className={styles.button} onClick={() => onDone(false)}>
          {t("compliance.assessment.cancel")}
        </button>
      </div>
    </form>
  );
}

function DeadlinesBlock({ obligation, regime, level, now }: BlockProps) {
  const t = useT();
  const deadlines = obligation.deadlines ?? [];
  return (
    <div className={styles.block}>
      <Heading level={level}>{t("compliance.card.deadlines")}</Heading>
      {deadlines.length === 0 ? (
        <p className={styles.muted}>{t("compliance.card.noDeadlines")}</p>
      ) : (
        <ul className={styles.deadlineList}>
          {deadlines.map((deadline) => (
            <li key={deadline.ruleId} className={styles.deadline} data-rule={deadline.ruleId}>
              <span className={styles.deadlineName}>{ruleName(regime, deadline.ruleId)}</span>
              <DeadlineKindLabel kind={deadline.kind} />
              {deadline.dueAt === null ? (
                <span className={styles.muted}>{t("compliance.deadline.pendingAnchor")}</span>
              ) : (
                <>
                  <span>
                    <DateTime iso={deadline.dueAt} />
                  </span>
                  {deadline.notRequired != null ? (
                    <NotRequired
                      dispensation={deadline.notRequired}
                      timeMasked={isMasked(obligation, "deadlines.notRequired.decidedAt")}
                    />
                  ) : deadline.metAt != null ? (
                    <>
                      <MetAt iso={deadline.metAt} />
                      {isMetLate(deadline) ? <MetLate /> : null}
                    </>
                  ) : (
                    <Countdown dueAt={deadline.dueAt} now={now} />
                  )}
                </>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function firstOpenRule(obligation: Obligation, regime: Regime | undefined): string {
  const open = (obligation.deadlines ?? []).find((d) => d.metAt == null && d.notRequired == null);
  return open?.ruleId ?? regime?.deadlines[0]?.id ?? obligation.deadlines?.[0]?.ruleId ?? "";
}

function ruleOptions(obligation: Obligation, regime: Regime | undefined) {
  const ids =
    regime !== undefined
      ? regime.deadlines.map((rule) => rule.id)
      : (obligation.deadlines ?? []).map((d) => d.ruleId);
  return ids.map((id) => ({ id, name: ruleName(regime, id) }));
}

function DraftEditor({ obligation, regime, level }: Omit<BlockProps, "now">) {
  const t = useT();
  const id = useId();
  const textRef = useRef<HTMLTextAreaElement>(null);
  const [ruleId, setRuleId] = useState(() => firstOpenRule(obligation, regime));
  const [text, setText] = useState("");
  const [cidRemoved, setCidRemoved] = useState<boolean | null>(null);
  const [copy, setCopy] = useState<CopyResult | null>(null);
  const mutation = useMutation({
    mutationFn: (rule: string) =>
      callApi(
        createReportDraft(obligation.ticketId, obligation.regimeId, { ruleId: rule }),
        schemas.CreateReportDraftResponse,
      ),
    onSuccess: (draft) => {
      setText(draft.textMd);
      setCidRemoved(draft.cidRemoved);
      setCopy(null);
    },
  });

  async function onCopy() {
    if (textRef.current === null) return;
    setCopy(await copyText(text, textRef.current));
  }

  return (
    <div className={styles.block}>
      <Heading level={level}>{t("compliance.draft.title")}</Heading>
      <div className={styles.inline}>
        <div className={styles.stack}>
          <label className={styles.field} htmlFor={`${id}-rule`}>
            {t("compliance.draft.rule")}
          </label>
          <select
            id={`${id}-rule`}
            className={styles.select}
            value={ruleId}
            onChange={(event) => setRuleId(event.target.value)}
          >
            {ruleOptions(obligation, regime).map((rule) => (
              <option key={rule.id} value={rule.id}>
                {rule.name}
              </option>
            ))}
          </select>
        </div>
        <button
          type="button"
          className={styles.button}
          disabled={mutation.isPending || ruleId === ""}
          onClick={() => mutation.mutate(ruleId)}
        >
          {t(mutation.isPending ? "compliance.draft.generating" : "compliance.draft.generate")}
        </button>
      </div>
      {mutation.isError ? (
        <p role="alert" className={styles.errorText}>
          {t("compliance.draft.failed")}
        </p>
      ) : null}
      {cidRemoved !== null ? (
        <p className={cidRemoved ? styles.muted : styles.warningText}>
          {t(cidRemoved ? "compliance.draft.cidRemoved" : "compliance.draft.cidKept")}
        </p>
      ) : null}
      <label className={styles.field} htmlFor={`${id}-text`}>
        {t("compliance.draft.text")}
      </label>
      <textarea
        id={`${id}-text`}
        ref={textRef}
        className={`${styles.textarea} ${styles.mono}`}
        rows={8}
        maxLength={20000}
        aria-describedby={`${id}-hint`}
        value={text}
        onChange={(event) => {
          setText(event.target.value);
          setCopy(null);
        }}
      />
      <p id={`${id}-hint`} className={styles.muted}>
        {t("compliance.draft.local")}
      </p>
      <div className={styles.actions}>
        <button
          type="button"
          className={styles.button}
          disabled={text === ""}
          onClick={() => void onCopy()}
        >
          {t("compliance.draft.copy")}
        </button>
        <p role="status" className={copy === "selected" ? styles.warningText : styles.success}>
          {copy === "copied" ? t("compliance.draft.copied") : null}
          {copy === "selected" ? t("compliance.draft.selected") : null}
        </p>
      </div>
    </div>
  );
}

function SubmissionsBlock({ obligation, regime, level, now }: BlockProps) {
  const t = useT();
  const submissions = obligation.submissions ?? [];
  return (
    <div className={styles.block}>
      <Heading level={level}>{t("compliance.submissions.title")}</Heading>
      {submissions.length === 0 ? (
        <p className={styles.muted}>{t("compliance.submissions.empty")}</p>
      ) : (
        <ul className={styles.plainList}>
          {submissions.map((submission) => (
            <li key={submission.id}>
              <SubmissionLine
                rule={ruleName(regime, submission.ruleId)}
                reference={submission.authorityReference}
                user={submission.submittedBy}
                iso={submission.submittedAt}
              />
            </li>
          ))}
        </ul>
      )}
      <SubmitForm obligation={obligation} regime={regime} level={level + 1} now={now} />
    </div>
  );
}

function SubmissionLine(props: { rule: string; reference: string; user: string; iso: string }) {
  const t = useT();
  const user = useDisplayName(props.user);
  const [before, after] = t("compliance.submissions.item", {
    rule: props.rule,
    reference: props.reference,
    user,
    time: "\u0000",
  }).split("\u0000");
  return (
    <>
      {before}
      <DateTime iso={props.iso} />
      {after}
    </>
  );
}

function SubmitForm({ obligation, regime, level, now }: BlockProps) {
  const t = useT();
  const id = useId();
  const queryClient = useQueryClient();
  const [ruleId, setRuleId] = useState(() => firstOpenRule(obligation, regime));
  const [submittedAt, setSubmittedAt] = useState(() => toLocalInputValue(now));
  const [reference, setReference] = useState("");
  const [delayReason, setDelayReason] = useState("");
  const [invalid, setInvalid] = useState(false);
  const [reasonMissing, setReasonMissing] = useState(false);
  const [saved, setSaved] = useState(false);
  /**
   * ADR 0028 PD5, AN-051: a submission after a passed legal (statutory) deadline of any
   * regime is accompanied by the reasons for the delay (the API answers 422
   * delay_reason_required). The form asks from the time entered and the server's due time;
   * once the server asked for a rule, the field stays (a stale due time or clock never
   * hides it).
   */
  const delay = useDelayReason();
  const at = fromLocalInputValue(submittedAt);
  const chosen = (obligation.deadlines ?? []).find((d) => d.ruleId === ruleId);
  const late = (at !== undefined && needsDelayReason(chosen, at)) || delay.askedFor(ruleId);
  const mutation = useMutation({
    mutationFn: (body: SubmissionCreate) =>
      callApi(
        createReportSubmission(obligation.ticketId, obligation.regimeId, body),
        schemas.CreateReportSubmissionResponse,
      ),
    onSuccess: (updated) => {
      storeObligation(queryClient, updated);
      setReference("");
      setDelayReason("");
      setSaved(true);
    },
    onError: (error, body) => {
      if (error instanceof ApiError && error.reason === DELAY_REASON_REQUIRED) {
        delay.serverAsked(body.ruleId);
        void queryClient.invalidateQueries({
          queryKey: complianceKeys.obligations(obligation.ticketId),
        });
      }
    },
  });

  function submit(event: FormEvent) {
    event.preventDefault();
    setSaved(false);
    const parsed = schemas.CreateReportSubmissionBody.safeParse({
      ruleId,
      submittedAt: fromLocalInputValue(submittedAt),
      authorityReference: reference.trim(),
    });
    if (!parsed.success) {
      setInvalid(true);
      return;
    }
    setInvalid(false);
    const reason = delayReason.trim();
    if (late && !delayReasonGiven(reason)) {
      setReasonMissing(true);
      return;
    }
    setReasonMissing(false);
    const { authorityReference, submittedAt: when } = parsed.data;
    mutation.mutate({
      ruleId: parsed.data.ruleId,
      submittedAt: when,
      authorityReference,
      ...(late ? { delayReason: reason } : {}),
    });
  }

  const conflict = mutation.error instanceof ApiError && mutation.error.status === 409;
  const reasonRequired =
    mutation.error instanceof ApiError && mutation.error.reason === "delay_reason_required";
  return (
    <form className={styles.form} onSubmit={submit} noValidate aria-labelledby={`${id}-title`}>
      <Heading level={level} id={`${id}-title`}>
        {t("compliance.submit.title")}
      </Heading>
      <p className={styles.muted}>{t("compliance.submit.note")}</p>
      <div className={styles.formGrid}>
        <div className={styles.stack}>
          <label className={styles.field} htmlFor={`${id}-rule`}>
            {t("compliance.submit.rule")}
          </label>
          <select
            id={`${id}-rule`}
            className={styles.select}
            value={ruleId}
            onChange={(event) => setRuleId(event.target.value)}
          >
            {ruleOptions(obligation, regime).map((rule) => (
              <option key={rule.id} value={rule.id}>
                {rule.name}
              </option>
            ))}
          </select>
        </div>
        <div className={styles.stack}>
          <label className={styles.field} htmlFor={`${id}-at`}>
            {t("compliance.submit.at")}
          </label>
          <input
            id={`${id}-at`}
            type="datetime-local"
            className={styles.input}
            required
            value={submittedAt}
            onChange={(event) => setSubmittedAt(event.target.value)}
          />
        </div>
        <div className={styles.stack}>
          <label className={styles.field} htmlFor={`${id}-ref`}>
            {t("compliance.submit.reference")}
          </label>
          <input
            id={`${id}-ref`}
            type="text"
            className={styles.input}
            required
            maxLength={200}
            autoComplete="off"
            aria-invalid={invalid}
            value={reference}
            onChange={(event) => setReference(event.target.value)}
          />
        </div>
      </div>
      {late ? (
        <div className={styles.stack}>
          <label className={styles.field} htmlFor={`${id}-delay`}>
            {t("compliance.submit.delayReason")}
          </label>
          <textarea
            id={`${id}-delay`}
            className={styles.input}
            rows={3}
            required
            maxLength={DELAY_REASON_MAX}
            aria-invalid={reasonMissing}
            aria-describedby={`${id}-delay-hint`}
            value={delayReason}
            onChange={(event) => setDelayReason(event.target.value)}
          />
          <p id={`${id}-delay-hint`} className={styles.muted}>
            {t("compliance.submit.delayHint")}
          </p>
        </div>
      ) : null}
      {invalid ? (
        <p role="alert" className={styles.errorText}>
          {t("compliance.submit.invalid")}
        </p>
      ) : null}
      {reasonMissing && !invalid && !reasonRequired ? (
        <p role="alert" className={styles.errorText}>
          {t("compliance.submit.delayRequired")}
        </p>
      ) : null}
      {mutation.isError ? (
        <p role="alert" className={styles.errorText}>
          {t(
            reasonRequired
              ? "compliance.submit.delayRequired"
              : conflict
                ? "compliance.submit.conflict"
                : "compliance.submit.failed",
          )}
        </p>
      ) : null}
      {saved ? (
        <p role="status" className={styles.success}>
          {t("compliance.submit.saved")}
        </p>
      ) : null}
      <div className={styles.actions}>
        <button type="submit" className={styles.primary} disabled={mutation.isPending}>
          {t("compliance.submit.save")}
        </button>
      </div>
    </form>
  );
}

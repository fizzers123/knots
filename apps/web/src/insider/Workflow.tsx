import { useId, useState, type FormEvent } from "react";

import { DateTime, Heading } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { bevelRaised } from "../styles/classes";
import { Button } from "../ui";
import { useClose, useRefer, useStartInvestigation, type InsiderCase } from "./api";
import {
  isJustification,
  worksCase,
  isPlainLine,
  isWhistleblowing,
  startApproved,
  type SessionUserLike,
} from "./model";
import { PlainText, Refusal, useOutage } from "./parts";

/**
 * The case's workflow (ADR 0029 IR1) for the owning team: start the investigation (open),
 * refer it or close it without a finding (investigating), close it with the receiving
 * function's outcome (referred). The outcome, once recorded, for every reader of the case.
 * A whistleblowing case stays open until Legal approves (409 `legal_approval_missing`): the
 * start is offered once Legal's approval is recorded (`StartApprovals`, AN-044).
 */
export function Workflow({
  insiderCase: c,
  user,
}: {
  insiderCase: InsiderCase;
  user: SessionUserLike | undefined;
}) {
  const t = useT();
  const titleId = useId();
  const team = worksCase(user, c);
  if (!team && c.outcome == null) return null;
  return (
    <section className={`${shared.workPanel} ${bevelRaised}`} aria-labelledby={titleId}>
      <Heading level={2} id={titleId}>
        {t("insider.workflow.title")}
      </Heading>
      {c.outcome != null ? <Outcome outcome={c.outcome} /> : null}
      {c.state === "closed" ? (
        <p className={shared.muted}>{t("insider.workflow.closedNote")}</p>
      ) : null}
      {team && c.state === "open" ? <Start insiderCase={c} /> : null}
      {team && c.state === "investigating" ? (
        <>
          <Refer insiderCase={c} />
          <CloseNoFinding insiderCase={c} />
        </>
      ) : null}
      {team && c.state === "referred" ? <CloseReferred insiderCase={c} /> : null}
    </section>
  );
}

function Outcome({ outcome }: { outcome: NonNullable<InsiderCase["outcome"]> }) {
  const t = useT();
  return (
    <div data-testid="insider-outcome">
      <Heading level={3}>{t("insider.outcome.title")}</Heading>
      <p>
        {t(`insider.outcome.${outcome.kind}`)}
        {outcome.reference != null ? (
          <>
            {" "}
            · <PlainText value={outcome.reference} />
          </>
        ) : null}
      </p>
      {outcome.rationale != null ? (
        <PlainText value={outcome.rationale} masked={outcome.masked} block />
      ) : null}
      <p className={shared.muted}>
        {t("insider.outcome.recordedBy", { userId: outcome.recordedBy })} ·{" "}
        <DateTime iso={outcome.recordedAt} />
      </p>
      {outcome.receivingReference != null && outcome.receivingRecordedOn != null ? (
        <p className={shared.muted}>
          {t("insider.outcome.receiving", {
            reference: outcome.receivingReference,
            date: outcome.receivingRecordedOn,
          })}
        </p>
      ) : null}
    </div>
  );
}

/**
 * AN-044: the start is offered once Legal's approval is recorded (AN-090: the button was
 * shown before it, and the API refused it with 409 `legal_approval_missing`).
 */
function Start({ insiderCase: c }: { insiderCase: InsiderCase }) {
  const t = useT();
  const start = useStartInvestigation(c.ticketId);
  const { report } = useOutage();
  const waitsForLegalApproval = isWhistleblowing(c) && !startApproved(c);
  if (waitsForLegalApproval) {
    return (
      <div>
        <p className={shared.muted}>{t("insider.workflow.whistleblowing")}</p>
      </div>
    );
  }
  return (
    <div>
      <p className={shared.muted}>{t("insider.workflow.startHint")}</p>
      <div className={shared.actions}>
        <Button
          variant="primary"
          disabled={start.isPending}
          onClick={() => start.mutate(undefined, { onError: report })}
        >
          {start.isPending ? t("insider.saving") : t("insider.workflow.start")}
        </Button>
      </div>
      {start.isError ? <Refusal error={start.error} /> : null}
    </div>
  );
}

function Refer({ insiderCase: c }: { insiderCase: InsiderCase }) {
  const t = useT();
  const refer = useRefer(c.ticketId);
  const { report } = useOutage();
  const [outcome, setOutcome] = useState<"referred_hr" | "referred_legal">("referred_hr");
  const [reference, setReference] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    const value = reference.trim();
    if (value === "" || !isPlainLine(value))
      return setProblem(t("insider.workflow.referenceRequired"));
    refer.mutate({ outcome, reference: value }, { onError: report });
  };
  return (
    <form className={shared.form} onSubmit={submit} aria-label={t("insider.workflow.refer")}>
      <Heading level={3}>{t("insider.workflow.refer")}</Heading>
      <div className={shared.grid}>
        <label>
          <span className={shared.label}>{t("insider.workflow.referTo")}</span>
          <select
            className={shared.select}
            value={outcome}
            onChange={(e) =>
              setOutcome(e.target.value === "referred_legal" ? "referred_legal" : "referred_hr")
            }
          >
            <option value="referred_hr">{t("insider.workflow.referred_hr")}</option>
            <option value="referred_legal">{t("insider.workflow.referred_legal")}</option>
          </select>
        </label>
        <label>
          <span className={shared.label}>{t("insider.workflow.reference")}</span>
          <input
            className={shared.input}
            value={reference}
            maxLength={200}
            onChange={(e) => setReference(e.target.value)}
          />
        </label>
      </div>
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      {refer.isError ? <Refusal error={refer.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" variant="primary" disabled={refer.isPending}>
          {refer.isPending ? t("insider.saving") : t("insider.workflow.refer")}
        </Button>
      </div>
    </form>
  );
}

function CloseNoFinding({ insiderCase: c }: { insiderCase: InsiderCase }) {
  const t = useT();
  const id = useId();
  const close = useClose(c.ticketId);
  const { report } = useOutage();
  const [rationale, setRationale] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    if (!isJustification(rationale)) return setProblem(t("insider.workflow.justificationRequired"));
    close.mutate({ rationale: rationale.trim() }, { onError: report });
  };
  return (
    <form
      className={shared.form}
      onSubmit={submit}
      aria-label={t("insider.workflow.closeNoFinding")}
    >
      <Heading level={3}>{t("insider.workflow.closeNoFinding")}</Heading>
      <label>
        <span className={shared.label}>{t("insider.workflow.rationale")}</span>
        <input
          className={shared.input}
          value={rationale}
          maxLength={2000}
          aria-describedby={`${id}-hint`}
          onChange={(e) => setRationale(e.target.value)}
        />
      </label>
      <span id={`${id}-hint`} className={shared.hint}>
        {t("insider.workflow.rationaleHint")}
      </span>
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      {close.isError ? <Refusal error={close.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" disabled={close.isPending}>
          {close.isPending ? t("insider.saving") : t("insider.workflow.closeNoFinding")}
        </Button>
      </div>
    </form>
  );
}

function CloseReferred({ insiderCase: c }: { insiderCase: InsiderCase }) {
  const t = useT();
  const id = useId();
  const close = useClose(c.ticketId);
  const { report } = useOutage();
  const [reference, setReference] = useState("");
  const [date, setDate] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    const value = reference.trim();
    if (value === "" || !isPlainLine(value) || !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
      return setProblem(t("insider.workflow.receivingRequired"));
    }
    close.mutate({ receivingReference: value, receivingRecordedOn: date }, { onError: report });
  };
  return (
    <form
      className={shared.form}
      onSubmit={submit}
      aria-label={t("insider.workflow.closeReferred")}
    >
      <Heading level={3}>{t("insider.workflow.closeReferred")}</Heading>
      <p id={`${id}-hint`} className={shared.hint}>
        {t("insider.workflow.receivingHint")}
      </p>
      <div className={shared.grid}>
        <label>
          <span className={shared.label}>{t("insider.workflow.receivingReference")}</span>
          <input
            className={shared.input}
            value={reference}
            maxLength={200}
            aria-describedby={`${id}-hint`}
            onChange={(e) => setReference(e.target.value)}
          />
        </label>
        <label>
          <span className={shared.label}>{t("insider.workflow.receivingDate")}</span>
          <input
            className={shared.input}
            type="date"
            value={date}
            onChange={(e) => setDate(e.target.value)}
          />
        </label>
      </div>
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      {close.isError ? <Refusal error={close.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" variant="primary" disabled={close.isPending}>
          {close.isPending ? t("insider.saving") : t("insider.workflow.closeReferred")}
        </Button>
      </div>
    </form>
  );
}

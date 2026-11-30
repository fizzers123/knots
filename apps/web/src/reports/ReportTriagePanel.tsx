import { useQuery } from "@tanstack/react-query";
import {
  schemas,
  type Classification,
  type Priority,
  type SecurityReportClose,
  type SecurityReportConvert,
  type SecurityReportOutcome,
} from "@vibesoar/contracts-ts";
import { useId, useState, type FormEvent } from "react";

import { Heading, TicketRef } from "../findings/shared";
import styles from "../findings/shared.module.css";
import {
  DetailedApiError,
  errorCode,
  errorStatus,
  mayWork,
  TICKET_ID_RE,
  type Ticket,
} from "../findings/sharedApi";
import { useT, type Translate } from "../i18n";
import { PhishingVerdict } from "../phishing/PhishingVerdict";
import { suggestedTriage, type PhishingTriage } from "../phishing/verdict";
import { bevelRaised } from "../styles/classes";
import { isMasked } from "../ticket/masked";
import { assignmentGroupsQueryOptions, meQueryOptions } from "../ticket/queries";
import { Button, Chip } from "../ui";
import {
  prepareReport,
  useCloseReport,
  useConvertReport,
  useRefreshReport,
  type PrepareStep,
} from "./api";

const PRIORITIES: readonly Priority[] = ["low", "medium", "high", "critical"];
const CLASSIFICATIONS: readonly Classification[] = ["internal", "confidential", "cid"];
/** The fixed reasons of `closeSecurityReport`; `converted_to_case` comes from a conversion. */
export const CLOSE_REASONS = [
  "no_threat",
  "duplicate",
  "already_handled",
  "marketing_or_spam",
  "other",
] as const satisfies readonly SecurityReportOutcome[];
type CloseReason = (typeof CLOSE_REASONS)[number];
const REPORT_STATES = new Set(["new", "triage", "converted", "closed"]);
const OUTCOME_MAX = 500;
const NOTE_MAX = 20_000;

function stateLabel(state: string, t: Translate): string {
  return REPORT_STATES.has(state) ? t(`reports.state.${state}`) : state;
}

/** The message for a failed conversion or closure; never response text. */
export function reportErrorMessage(error: unknown, t: Translate): string {
  const code = errorCode(error);
  if (code === "invalid_transition") {
    const next = error instanceof DetailedApiError ? error.allowedNextStates : [];
    const allowed =
      next.length === 0
        ? t("reports.error.noNext")
        : t("reports.error.allowedNext", {
            states: next.map((state) => stateLabel(state, t)).join(", "),
          });
    return `${t("reports.error.invalidTransition")} ${allowed}`;
  }
  if (code === "incident_closed") return t("reports.error.incidentClosed");
  if (errorStatus(error) === 422 || code === "validation_failed") return t("reports.error.invalid");
  if (errorStatus(error) === 404) return t("reports.error.notFound");
  if (errorStatus(error) === 403 || code === "forbidden") return t("findings.shared.forbidden");
  return t("findings.shared.failed");
}

type Outcome =
  { kind: "converted"; incidentId: string; created: boolean; signals: number } | { kind: "closed" };

/**
 * Triage of a security report (SEC-RPT): "Convert to incident" (a new incident, or join
 * an open one) and "Close with reason". Workflow: new -> triage -> converted | closed,
 * new -> closed. Converting needs `triage` (`409 invalid_transition` otherwise).
 *
 * `verdict`: the KNOTS Simple Phishing Triage verdict on the reported mail (SM-014). It
 * pre-fills the triage (the suggested action comes first; "clean" preselects the reason
 * "no threat"); the analyst still decides. Not served by the API yet (pending contract).
 */
export function ReportTriagePanel({
  ticket,
  verdict,
}: {
  ticket: Ticket;
  verdict?: PhishingTriage;
}) {
  const t = useT();
  const suggestion = suggestedTriage(verdict);
  const closeFirst = suggestion?.kind === "close";
  const titleId = useId();
  const me = useQuery(meQueryOptions);
  const [open, setOpen] = useState<"convert" | "close" | null>(null);
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  const works = mayWork(me.data?.user, ticket);
  /**
   * From `new` too: the forms first assign the report and move it to triage (each step
   * audited on its own), so triage takes one form instead of three controls.
   */
  const canConvert = works && (ticket.state === "new" || ticket.state === "triage");
  const canClose = works && (ticket.state === "new" || ticket.state === "triage");
  const myId = me.data?.user.id ?? "";
  const closeButton = (
    <Button
      variant={closeFirst ? "primary" : "default"}
      onClick={() => {
        setOutcome(null);
        setOpen("close");
      }}
    >
      {t("reports.close.open")}
    </Button>
  );

  return (
    <section className={`${styles.workPanel} ${bevelRaised}`} aria-labelledby={titleId}>
      <div className={styles.panelHeader}>
        <Heading level={2} id={titleId}>
          {t("reports.panel.title")}
        </Heading>
        <Chip>{stateLabel(ticket.state, t)}</Chip>
      </div>
      <p className={styles.muted}>{t("reports.panel.intro")}</p>
      <StateNote ticket={ticket} />
      {verdict !== undefined ? <PhishingVerdict triage={verdict} /> : null}
      {outcome !== null ? (
        <p role="status" className={styles.success}>
          {outcome.kind === "closed" ? (
            t("reports.close.done")
          ) : (
            <>
              {t(outcome.created ? "reports.convert.created" : "reports.convert.joined")}{" "}
              <TicketRef ticketId={outcome.incidentId} />{" "}
              <span>{t("reports.convert.signals", { count: outcome.signals })}</span>
            </>
          )}
        </p>
      ) : null}
      {me.data !== undefined && !works && (ticket.state === "new" || ticket.state === "triage") ? (
        <p className={styles.muted}>{t("reports.readOnly")}</p>
      ) : null}
      {(canConvert || canClose) && open === null ? (
        <div className={styles.actions}>
          {canClose && closeFirst ? closeButton : null}
          {canConvert ? (
            <Button
              variant={closeFirst ? "default" : "primary"}
              onClick={() => {
                setOutcome(null);
                setOpen("convert");
              }}
            >
              {t("reports.convert.open")}
            </Button>
          ) : null}
          {canClose && !closeFirst ? closeButton : null}
        </div>
      ) : null}
      {open === "convert" && canConvert ? (
        <ConvertForm
          ticket={ticket}
          myId={myId}
          onCancel={() => setOpen(null)}
          onDone={(result) => {
            setOpen(null);
            setOutcome(result);
          }}
        />
      ) : null}
      {open === "close" && canClose ? (
        <CloseForm
          ticket={ticket}
          myId={myId}
          suggestedReason={suggestion?.kind === "close" ? suggestion.reason : null}
          onCancel={() => setOpen(null)}
          onDone={() => {
            setOpen(null);
            setOutcome({ kind: "closed" });
          }}
        />
      ) : null}
    </section>
  );
}

function StateNote({ ticket }: { ticket: Ticket }) {
  const t = useT();
  if (ticket.state === "converted") {
    return ticket.parentId != null ? (
      <p>
        {t("reports.status.converted")} <TicketRef ticketId={ticket.parentId} />
      </p>
    ) : (
      <p>{t("reports.status.convertedNoParent")}</p>
    );
  }
  if (REPORT_STATES.has(ticket.state)) {
    return <p className={styles.notice}>{t(`reports.status.${ticket.state}`)}</p>;
  }
  return null;
}

interface FieldIds {
  error: (name: string) => string;
  hint: (name: string) => string;
  field: (name: string) => string;
}

function useFieldIds(): FieldIds {
  const baseId = useId();
  return {
    error: (name) => `${baseId}-${name}-error`,
    hint: (name) => `${baseId}-${name}-hint`,
    field: (name) => `${baseId}-${name}`,
  };
}

function describedBy(ids: FieldIds, name: string, errors: Record<string, string>, hint: boolean) {
  const parts = [hint ? ids.hint(name) : null, errors[name] === undefined ? null : ids.error(name)]
    .filter((part): part is string => part !== null)
    .join(" ");
  return {
    ...(parts === "" ? {} : { "aria-describedby": parts }),
    ...(errors[name] === undefined ? {} : { "aria-invalid": true as const }),
  };
}

function FieldError({
  ids,
  name,
  errors,
}: {
  ids: FieldIds;
  name: string;
  errors: Record<string, string>;
}) {
  const text = errors[name];
  return text === undefined ? null : (
    <p id={ids.error(name)} className={styles.fieldError}>
      {text}
    </p>
  );
}

/** Internal note and requester reply, shared by both forms. */
function NoteAndReply({
  ids,
  errors,
  note,
  setNote,
  reply,
  setReply,
  replyRequired,
}: {
  ids: FieldIds;
  errors: Record<string, string>;
  note: string;
  setNote: (value: string) => void;
  reply: string;
  setReply: (value: string) => void;
  replyRequired: boolean;
}) {
  const t = useT();
  return (
    <>
      <div>
        <label className={styles.label} htmlFor={ids.field("note")}>
          {t("reports.field.note")}
        </label>
        <textarea
          id={ids.field("note")}
          className={styles.textarea}
          rows={3}
          value={note}
          onChange={(event) => setNote(event.target.value)}
          {...describedBy(ids, "note", errors, true)}
        />
        <p id={ids.hint("note")} className={styles.hint}>
          {t("reports.field.noteHint")}
        </p>
        <FieldError ids={ids} name="note" errors={errors} />
      </div>
      <div>
        <label className={styles.label} htmlFor={ids.field("outcome")}>
          {t("reports.field.outcome")}
        </label>
        <textarea
          id={ids.field("outcome")}
          className={styles.textarea}
          rows={2}
          value={reply}
          required={replyRequired}
          onChange={(event) => setReply(event.target.value)}
          {...describedBy(ids, "outcome", errors, true)}
        />
        <p id={ids.hint("outcome")} className={styles.hint}>
          {t(replyRequired ? "reports.field.outcomeHint" : "reports.close.outcomeHint")}
        </p>
        <FieldError ids={ids} name="outcome" errors={errors} />
      </div>
    </>
  );
}

/**
 * Runs the preparation steps of a report in `new` before the triage call and turns a
 * refusal into a message that names the step. The ticket page is refreshed after a
 * partly done sequence, so it shows what changed.
 */
function usePrepare(ticket: Ticket, myId: string, needsTriage: boolean) {
  const t = useT();
  const refresh = useRefreshReport(ticket.id);
  const [step, setStep] = useState<PrepareStep | null>(null);
  const run = async (): Promise<string | null> => {
    const failed = await prepareReport(ticket, myId, needsTriage, setStep);
    setStep(null);
    if (failed === null) return null;
    await refresh();
    return `${t(`reports.prepare.failed.${failed.step}`)} ${reportErrorMessage(failed.error, t)}`;
  };
  return { step, run };
}

/** What happens on submit for a report in `new`, and the step running now. */
function PrepareNote({
  ticket,
  convert,
  step,
}: {
  ticket: Ticket;
  convert: boolean;
  step: PrepareStep | null;
}) {
  const t = useT();
  const toTriage = convert && ticket.state === "new";
  if (!toTriage && ticket.assigneeId != null) return null;
  return (
    <>
      <p className={styles.hint}>
        {t(toTriage ? "reports.prepare.convert" : "reports.prepare.assign")}
      </p>
      <p role="status" className={styles.hint}>
        {step === null ? "" : t(`reports.prepare.step.${step}`)}
      </p>
    </>
  );
}

function classificationsFrom(current: Classification): readonly Classification[] {
  return CLASSIFICATIONS.slice(CLASSIFICATIONS.indexOf(current));
}

/**
 * A field the report's `maskedFields` names starts empty (or at its default), never with
 * the marker copied into the new incident (AN-083). Staff read the full view, which always
 * has a priority and a team.
 */
function ConvertForm({
  ticket,
  myId,
  onCancel,
  onDone,
}: {
  ticket: Ticket;
  myId: string;
  onCancel: () => void;
  onDone: (outcome: Outcome) => void;
}) {
  const t = useT();
  const ids = useFieldIds();
  const convert = useConvertReport(ticket.id);
  const prepare = usePrepare(ticket, myId, true);
  const groups = useQuery(assignmentGroupsQueryOptions);
  const [mode, setMode] = useState<"new" | "join">("new");
  const [title, setTitle] = useState(isMasked(ticket, "title") ? "" : ticket.title);
  const [priority, setPriority] = useState<Priority>(
    isMasked(ticket, "priority") ? "medium" : (ticket.priority ?? "medium"),
  );
  const [classification, setClassification] = useState<Classification>(ticket.classification);
  const [team, setTeam] = useState(
    isMasked(ticket, "assignmentGroupId") ? "" : (ticket.assignmentGroupId ?? ""),
  );
  const [incidentId, setIncidentId] = useState("");
  const [note, setNote] = useState("");
  const [reply, setReply] = useState(t("reports.convert.defaultOutcome"));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [failure, setFailure] = useState<string | null>(null);
  const teamOptions = groups.data ?? [];
  const knownTeam = teamOptions.some((group) => group.id === team);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const found: Record<string, string> = {};
    const outcome = reply.trim();
    if (outcome === "" || outcome.length > OUTCOME_MAX)
      found.outcome = t("reports.invalid.outcome");
    if (note.length > NOTE_MAX) found.note = t("reports.invalid.note");
    const joinId = incidentId.trim().toUpperCase();
    if (mode === "join" && !(TICKET_ID_RE.test(joinId) && joinId.startsWith("SEC-INC-"))) {
      found.incidentId = t("reports.invalid.incidentId");
    }
    if (mode === "new" && (title.trim() === "" || title.trim().length > 300)) {
      found.title = t("reports.invalid.title");
    }
    setErrors(found);
    if (Object.keys(found).length > 0) return;

    const body: SecurityReportConvert =
      mode === "join"
        ? { incidentId: joinId, noteMd: note, outcome }
        : {
            title: title.trim(),
            priority,
            classification,
            assignmentGroupId: team,
            noteMd: note,
            outcome,
          };
    if (!schemas.ConvertSecurityReportBody.safeParse(body).success) {
      setFailure(t("reports.error.invalid"));
      return;
    }
    const refused = await prepare.run();
    if (refused !== null) {
      setFailure(refused);
      return;
    }
    try {
      const result = await convert.mutateAsync(body);
      onDone({
        kind: "converted",
        incidentId: result.incident.id,
        created: result.created,
        signals: result.signalIds?.length ?? 0,
      });
    } catch (error: unknown) {
      setFailure(reportErrorMessage(error, t));
    }
  };

  return (
    <form className={styles.form} onSubmit={(event) => void submit(event)} noValidate>
      <Heading level={3}>{t("reports.convert.title")}</Heading>
      <fieldset className={styles.fieldset}>
        <legend className={styles.legend}>{t("reports.convert.mode")}</legend>
        {(["new", "join"] as const).map((value) => (
          <label key={value} className={styles.choice}>
            <input
              type="radio"
              name={ids.field("mode")}
              value={value}
              checked={mode === value}
              onChange={() => setMode(value)}
            />
            {t(value === "new" ? "reports.convert.modeNew" : "reports.convert.modeJoin")}
          </label>
        ))}
      </fieldset>
      {mode === "new" ? (
        <div className={styles.grid}>
          <div>
            <label className={styles.label} htmlFor={ids.field("title")}>
              {t("reports.convert.incidentTitle")}
            </label>
            <input
              id={ids.field("title")}
              className={styles.input}
              value={title}
              maxLength={300}
              onChange={(event) => setTitle(event.target.value)}
              {...describedBy(ids, "title", errors, false)}
            />
            <FieldError ids={ids} name="title" errors={errors} />
          </div>
          <div>
            <label className={styles.label} htmlFor={ids.field("priority")}>
              {t("reports.convert.priority")}
            </label>
            <select
              id={ids.field("priority")}
              className={styles.select}
              value={priority}
              onChange={(event) => {
                const next = PRIORITIES.find((p) => p === event.target.value);
                if (next !== undefined) setPriority(next);
              }}
            >
              {PRIORITIES.map((p) => (
                <option key={p} value={p}>
                  {t(`ticket.priority.${p}`)}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className={styles.label} htmlFor={ids.field("classification")}>
              {t("reports.convert.classification")}
            </label>
            <select
              id={ids.field("classification")}
              className={styles.select}
              value={classification}
              aria-describedby={ids.hint("classification")}
              onChange={(event) => {
                const next = CLASSIFICATIONS.find((c) => c === event.target.value);
                if (next !== undefined) setClassification(next);
              }}
            >
              {classificationsFrom(ticket.classification).map((c) => (
                <option key={c} value={c}>
                  {t(`ticket.classification.${c}`)}
                </option>
              ))}
            </select>
            <p id={ids.hint("classification")} className={styles.hint}>
              {t("reports.convert.classificationHint")}
            </p>
          </div>
          <div>
            <label className={styles.label} htmlFor={ids.field("team")}>
              {t("reports.convert.team")}
            </label>
            <select
              id={ids.field("team")}
              className={styles.select}
              value={team}
              onChange={(event) => setTeam(event.target.value)}
            >
              {knownTeam ? null : <option value={team}>{team}</option>}
              {teamOptions.map((group) => (
                <option key={group.id} value={group.id}>
                  {group.name}
                </option>
              ))}
            </select>
          </div>
        </div>
      ) : (
        <div>
          <label className={styles.label} htmlFor={ids.field("incidentId")}>
            {t("reports.convert.incidentId")}
          </label>
          <input
            id={ids.field("incidentId")}
            className={styles.input}
            value={incidentId}
            autoComplete="off"
            onChange={(event) => setIncidentId(event.target.value)}
            {...describedBy(ids, "incidentId", errors, true)}
          />
          <p id={ids.hint("incidentId")} className={styles.hint}>
            {t("reports.convert.incidentIdHint")}
          </p>
          <FieldError ids={ids} name="incidentId" errors={errors} />
        </div>
      )}
      <NoteAndReply
        ids={ids}
        errors={errors}
        note={note}
        setNote={setNote}
        reply={reply}
        setReply={setReply}
        replyRequired
      />
      <PrepareNote ticket={ticket} convert step={prepare.step} />
      {failure !== null ? (
        <p role="alert" className={styles.fieldError}>
          {failure}
        </p>
      ) : null}
      <div className={styles.actions}>
        <Button
          variant="primary"
          type="submit"
          disabled={convert.isPending || prepare.step !== null}
        >
          {convert.isPending ? t("reports.convert.submitting") : t("reports.convert.submit")}
        </Button>
        <Button onClick={onCancel}>{t("findings.shared.cancel")}</Button>
      </div>
    </form>
  );
}

function CloseForm({
  ticket,
  myId,
  suggestedReason,
  onCancel,
  onDone,
}: {
  ticket: Ticket;
  myId: string;
  suggestedReason: CloseReason | null;
  onCancel: () => void;
  onDone: () => void;
}) {
  const t = useT();
  const ids = useFieldIds();
  const close = useCloseReport(ticket.id);
  const prepare = usePrepare(ticket, myId, false);
  const [reason, setReason] = useState<CloseReason | null>(suggestedReason);
  const [note, setNote] = useState("");
  const [reply, setReply] = useState("");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [failure, setFailure] = useState<string | null>(null);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const found: Record<string, string> = {};
    if (reason === null) found.reason = t("reports.invalid.reason");
    const outcome = reply.trim();
    if (outcome.length > OUTCOME_MAX) found.outcome = t("reports.invalid.outcomeLong");
    if (note.length > NOTE_MAX) found.note = t("reports.invalid.note");
    setErrors(found);
    if (Object.keys(found).length > 0 || reason === null) return;
    const body: SecurityReportClose = {
      reason,
      noteMd: note,
      ...(outcome === "" ? {} : { outcome }),
    };
    if (!schemas.CloseSecurityReportBody.safeParse(body).success) {
      setFailure(t("findings.shared.failed"));
      return;
    }
    const refused = await prepare.run();
    if (refused !== null) {
      setFailure(refused);
      return;
    }
    try {
      await close.mutateAsync(body);
      onDone();
    } catch (error: unknown) {
      setFailure(reportErrorMessage(error, t));
    }
  };

  return (
    <form className={styles.form} onSubmit={(event) => void submit(event)} noValidate>
      <Heading level={3}>{t("reports.close.title")}</Heading>
      <fieldset className={styles.fieldset} {...describedBy(ids, "reason", errors, false)}>
        <legend className={styles.legend}>{t("reports.close.reason")}</legend>
        {CLOSE_REASONS.map((value) => (
          <label key={value} className={styles.choice}>
            <input
              type="radio"
              name={ids.field("reason")}
              value={value}
              checked={reason === value}
              onChange={() => setReason(value)}
            />
            {t(`reports.reason.${value}`)}
          </label>
        ))}
        <FieldError ids={ids} name="reason" errors={errors} />
      </fieldset>
      <NoteAndReply
        ids={ids}
        errors={errors}
        note={note}
        setNote={setNote}
        reply={reply}
        setReply={setReply}
        replyRequired={false}
      />
      <PrepareNote ticket={ticket} convert={false} step={prepare.step} />
      {failure !== null ? (
        <p role="alert" className={styles.fieldError}>
          {failure}
        </p>
      ) : null}
      <div className={styles.actions}>
        <Button variant="primary" type="submit" disabled={close.isPending || prepare.step !== null}>
          {close.isPending ? t("reports.close.submitting") : t("reports.close.submit")}
        </Button>
        <Button onClick={onCancel}>{t("findings.shared.cancel")}</Button>
      </div>
    </form>
  );
}

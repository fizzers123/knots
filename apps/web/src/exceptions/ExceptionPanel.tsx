import { useQuery } from "@tanstack/react-query";
import {
  schemas,
  type CompensatingControl,
  type ExceptionDetailsUpdate,
} from "@vibesoar/contracts-ts";
import { useId, useState, type FormEvent } from "react";

import {
  DateTime,
  DueClock,
  formatDateTime,
  fromLocalInputValue,
  Heading,
  LoadError,
  Loading,
  RefLink,
  toLocalInputValue,
  TicketRef,
  useNow,
  UserRef,
} from "../findings/shared";
import styles from "../findings/shared.module.css";
import {
  DetailedApiError,
  errorCode,
  errorStatus,
  mayWork,
  TICKET_ID_RE,
  USER_ID_RE,
  type Ticket,
} from "../findings/sharedApi";
import { useLocale, useT, type Translate } from "../i18n";
import { bevelRaised } from "../styles/classes";
import { meQueryOptions } from "../ticket/queries";
import { Button, Chip } from "../ui";
import { exceptionQueryOptions, maxExpiry, useUpdateException, type ExceptionDetails } from "./api";

/** Once approved, the accepted risk is fixed (KN-016 README, exceptions). */
const LOCKED_STATES: ReadonlySet<string> = new Set(["approved", "active"]);
/** Final states: no change at all (`409 exception_closed`). */
const FINAL_STATES: ReadonlySet<string> = new Set(["rejected", "expired", "revoked"]);
const CONTROL_ID_RE = /^[a-z][a-z0-9_-]{1,63}$/;

const FIELD_KEYS: Readonly<Record<string, string>> = {
  riskOwnerId: "exceptions.field.riskOwner",
  riskStatement: "exceptions.field.riskStatement",
  compensatingControls: "exceptions.field.controls",
  expiresAt: "exceptions.field.expiresAt",
  coveredTicketIds: "exceptions.field.covered",
};

export function exceptionErrorMessage(error: unknown, t: Translate): string {
  const code = errorCode(error);
  if (code === "approved_exception_locked") {
    const fields = error instanceof DetailedApiError ? error.fields : [];
    const names = fields.map((field) => {
      const key = FIELD_KEYS[field];
      return key === undefined ? field : t(key);
    });
    return t("exceptions.error.locked", { fields: names.join(", ") });
  }
  if (code === "exception_closed") return t("exceptions.error.closed");
  if (code === "details_missing") return t("exceptions.error.detailsMissing");
  if (errorStatus(error) === 422 || code === "validation_failed") {
    return t("exceptions.error.invalid");
  }
  if (errorStatus(error) === 403 || code === "forbidden") return t("findings.shared.forbidden");
  return t("findings.shared.failed");
}

function stoppedLabel(state: string, t: Translate): string | undefined {
  if (state === "expired") return t("exceptions.clock.expired");
  if (state === "revoked") return t("exceptions.clock.revoked");
  if (state === "rejected") return t("exceptions.clock.rejected");
  return undefined;
}

/**
 * The exception panel on a SEC-EXC work item: risk owner, risk statement, compensating
 * controls, expiry clock and reminder, covered work items, and an edit form that honours
 * the fields fixed once the exception is approved (`409 approved_exception_locked`).
 */
export function ExceptionPanel({ ticket }: { ticket: Ticket }) {
  const t = useT();
  const titleId = useId();
  const details = useQuery(exceptionQueryOptions(ticket.id));
  const me = useQuery(meQueryOptions);
  const now = useNow();
  const [editing, setEditing] = useState(false);
  const [saved, setSaved] = useState(false);
  const works = mayWork(me.data?.user, ticket);
  const final = FINAL_STATES.has(ticket.state);
  const missing = details.isError && errorStatus(details.error) === 404;
  const canEdit = works && !final && (details.data !== undefined || missing);

  return (
    <section className={`${styles.workPanel} ${bevelRaised}`} aria-labelledby={titleId}>
      <div className={styles.panelHeader}>
        <Heading level={2} id={titleId}>
          {t("exceptions.panel.title")}
        </Heading>
        {canEdit && !editing ? (
          <Button
            onClick={() => {
              setSaved(false);
              setEditing(true);
            }}
          >
            {t(missing ? "exceptions.edit.record" : "exceptions.edit.open")}
          </Button>
        ) : null}
      </div>
      <p className={styles.muted}>{t("exceptions.panel.intro")}</p>
      {details.isPending ? <Loading /> : null}
      {missing ? <p className={styles.muted}>{t("exceptions.panel.missing")}</p> : null}
      {details.isError && !missing ? (
        <LoadError
          message={t("exceptions.panel.loadError")}
          onRetry={() => void details.refetch()}
        />
      ) : null}
      {details.data !== undefined ? (
        <ExceptionFacts details={details.data} state={ticket.state} now={now} />
      ) : null}
      {saved ? (
        <p role="status" className={styles.success}>
          {t("findings.shared.saved")}
        </p>
      ) : null}
      {works && final ? <p className={styles.muted}>{t("exceptions.edit.finalHint")}</p> : null}
      {editing && canEdit ? (
        <ExceptionForm
          ticket={ticket}
          details={details.data}
          locked={LOCKED_STATES.has(ticket.state)}
          now={now}
          onDone={(didSave) => {
            setEditing(false);
            setSaved(didSave);
          }}
        />
      ) : null}
    </section>
  );
}

function ExceptionFacts({
  details,
  state,
  now,
}: {
  details: ExceptionDetails;
  state: string;
  now: number;
}) {
  const t = useT();
  const covered = details.coveredTicketIds ?? [];
  const stopped = stoppedLabel(state, t);
  const reminderDue = stopped === undefined && Date.parse(details.reminderAt) <= now;
  return (
    <dl className={styles.facts}>
      <dt>{t("exceptions.field.riskOwner")}</dt>
      <dd>
        <UserRef userId={details.riskOwnerId} />
      </dd>
      <dt>{t("exceptions.field.riskStatement")}</dt>
      <dd className={styles.text}>{details.riskStatement}</dd>
      <dt>{t("exceptions.field.controls")}</dt>
      <dd>
        <ul className={styles.list} aria-label={t("exceptions.field.controls")}>
          {details.compensatingControls.map((control, index) => (
            <li key={index}>
              <span className={styles.text}>{control.description}</span>
              {control.controlId != null ? (
                <>
                  {" "}
                  <Chip shape="box" mono>
                    {control.controlId}
                  </Chip>
                </>
              ) : null}
            </li>
          ))}
        </ul>
      </dd>
      <dt>{t("exceptions.field.requestedAt")}</dt>
      <dd>
        <DateTime iso={details.requestedAt} />
      </dd>
      <dt>{t("exceptions.field.approvedAt")}</dt>
      <dd>
        {details.approvedAt != null ? (
          <DateTime iso={details.approvedAt} />
        ) : (
          <span className={styles.muted}>{t("exceptions.notApproved")}</span>
        )}
      </dd>
      <dt>{t("exceptions.field.expiresAt")}</dt>
      <dd>
        <span className={styles.clockLine}>
          <DateTime iso={details.expiresAt} />
          <DueClock
            dueAt={details.expiresAt}
            now={now}
            stoppedLabel={stopped}
            warnWithinDays={30}
          />
        </span>
      </dd>
      <dt>{t("exceptions.field.reminderAt")}</dt>
      <dd>
        <span className={styles.clockLine}>
          <DateTime iso={details.reminderAt} />
          {reminderDue ? <Chip tone="warning">{t("exceptions.reminder.due")}</Chip> : null}
        </span>
        <p className={styles.hint}>{t("exceptions.reminder.hint")}</p>
      </dd>
      <dt>{t("exceptions.field.covered")}</dt>
      <dd>
        {covered.length === 0 ? (
          <span className={styles.muted}>{t("exceptions.covered.none")}</span>
        ) : (
          <ul className={styles.chips} aria-label={t("exceptions.field.covered")}>
            {covered.map((id) => (
              <li key={id}>
                <Chip shape="box">
                  <RefLink refId={id} />
                </Chip>
              </li>
            ))}
          </ul>
        )}
      </dd>
    </dl>
  );
}

interface FormErrors {
  owner?: string;
  statement?: string;
  controls?: string;
  expiry?: string;
  covered?: string;
}

interface ControlLike {
  description: string;
  controlId?: string | null | undefined;
}

function sameControls(a: readonly ControlLike[], b: readonly ControlLike[]) {
  return (
    a.length === b.length &&
    a.every(
      (x, i) =>
        x.description === b[i]?.description && (x.controlId ?? null) === (b[i]?.controlId ?? null),
    )
  );
}

function ExceptionForm({
  ticket,
  details,
  locked,
  now,
  onDone,
}: {
  ticket: Ticket;
  /** Undefined: the first update records the details. */
  details: ExceptionDetails | undefined;
  locked: boolean;
  now: number;
  onDone: (saved: boolean) => void;
}) {
  const t = useT();
  const locale = useLocale();
  const baseId = useId();
  const update = useUpdateException(ticket.id);
  const [owner, setOwner] = useState(details?.riskOwnerId ?? "");
  const [statement, setStatement] = useState(details?.riskStatement ?? "");
  const [controls, setControls] = useState<CompensatingControl[]>(() =>
    (details?.compensatingControls ?? [{ description: "" }]).map((c) => ({
      description: c.description,
      controlId: c.controlId ?? null,
    })),
  );
  const [expiry, setExpiry] = useState(
    details === undefined ? "" : toLocalInputValue(details.expiresAt),
  );
  const [covered, setCovered] = useState<string[]>(details?.coveredTicketIds ?? []);
  const [newCovered, setNewCovered] = useState("");
  const [errors, setErrors] = useState<FormErrors>({});
  const [message, setMessage] = useState<string | null>(null);

  const approved = details?.approvedAt ?? null;
  const anchor = approved ?? details?.requestedAt ?? ticket.createdAt;
  const anchorName = t(
    approved === null ? "exceptions.anchor.request" : "exceptions.anchor.approval",
  );
  const latest = maxExpiry(anchor);
  const lockedMax = locked && details !== undefined ? details.expiresAt : undefined;
  const ids = {
    owner: `${baseId}-owner`,
    statement: `${baseId}-statement`,
    expiry: `${baseId}-expiry`,
    newCovered: `${baseId}-covered`,
    hint: (name: string) => `${baseId}-${name}-hint`,
    error: (name: string) => `${baseId}-${name}-error`,
  };

  const addCovered = () => {
    const id = newCovered.trim().toUpperCase();
    if (!TICKET_ID_RE.test(id)) {
      setErrors((e) => ({ ...e, covered: t("exceptions.invalid.covered") }));
      return;
    }
    setErrors((current) =>
      Object.fromEntries(Object.entries(current).filter(([name]) => name !== "covered")),
    );
    setCovered((list) => (list.includes(id) ? list : [...list, id]));
    setNewCovered("");
  };

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setMessage(null);
    const found: FormErrors = {};
    const riskOwnerId = owner.trim();
    const riskStatement = statement.trim();
    const cleaned = controls.map((c) => {
      const controlId = (c.controlId ?? "").trim();
      return { description: c.description.trim(), controlId: controlId === "" ? null : controlId };
    });
    if (!USER_ID_RE.test(riskOwnerId)) found.owner = t("exceptions.invalid.owner");
    if (riskStatement === "" || riskStatement.length > 2000) {
      found.statement = t("exceptions.invalid.statement");
    }
    if (
      cleaned.length === 0 ||
      cleaned.some(
        (c) =>
          c.description === "" ||
          c.description.length > 500 ||
          (c.controlId !== null && !CONTROL_ID_RE.test(c.controlId)),
      )
    ) {
      found.controls = t("exceptions.invalid.controls");
    }
    const expiresAt = fromLocalInputValue(expiry);
    if (
      expiresAt === undefined ||
      Date.parse(expiresAt) <= now ||
      Date.parse(expiresAt) > Date.parse(latest)
    ) {
      found.expiry = t("exceptions.invalid.expiry", { anchor: anchorName });
    } else if (lockedMax !== undefined && Date.parse(expiresAt) > Date.parse(lockedMax)) {
      found.expiry = t("exceptions.invalid.expiryLater");
    }
    setErrors(found);
    if (Object.keys(found).length > 0 || expiresAt === undefined) return;

    const patch: ExceptionDetailsUpdate = {};
    if (details === undefined) {
      Object.assign(patch, {
        riskOwnerId,
        riskStatement,
        compensatingControls: cleaned,
        expiresAt,
        coveredTicketIds: covered,
      });
    } else {
      if (riskOwnerId !== details.riskOwnerId) patch.riskOwnerId = riskOwnerId;
      if (!locked && riskStatement !== details.riskStatement) patch.riskStatement = riskStatement;
      if (!locked && !sameControls(cleaned, details.compensatingControls)) {
        patch.compensatingControls = cleaned;
      }
      if (Date.parse(expiresAt) !== Date.parse(details.expiresAt)) patch.expiresAt = expiresAt;
      const before = details.coveredTicketIds ?? [];
      if (before.length !== covered.length || before.some((id, i) => covered[i] !== id)) {
        patch.coveredTicketIds = covered;
      }
    }
    if (Object.keys(patch).length === 0) {
      setMessage(t("findings.shared.nothingChanged"));
      return;
    }
    if (!schemas.UpdateExceptionDetailsBody.safeParse(patch).success) {
      setMessage(t("exceptions.error.invalid"));
      return;
    }
    try {
      await update.mutateAsync(patch);
      onDone(true);
    } catch (error: unknown) {
      setMessage(exceptionErrorMessage(error, t));
    }
  };

  const described = (name: keyof FormErrors, hint?: string) => {
    const parts = [hint, errors[name] === undefined ? undefined : ids.error(name)].filter(
      (part): part is string => part !== undefined,
    );
    return {
      ...(parts.length === 0 ? {} : { "aria-describedby": parts.join(" ") }),
      ...(errors[name] === undefined ? {} : { "aria-invalid": true as const }),
    };
  };
  const fieldError = (name: keyof FormErrors) =>
    errors[name] === undefined ? null : (
      <p id={ids.error(name)} className={styles.fieldError}>
        {errors[name]}
      </p>
    );

  return (
    <form className={styles.form} onSubmit={(event) => void submit(event)} noValidate>
      <Heading level={3}>
        {t(details === undefined ? "exceptions.edit.recordTitle" : "exceptions.edit.title")}
      </Heading>
      {locked ? <p className={styles.notice}>{t("exceptions.edit.locked")}</p> : null}
      <div>
        <label className={styles.label} htmlFor={ids.owner}>
          {t("exceptions.field.riskOwner")}
        </label>
        <input
          id={ids.owner}
          className={styles.input}
          value={owner}
          autoComplete="off"
          onChange={(event) => setOwner(event.target.value)}
          {...described("owner", ids.hint("owner"))}
        />
        <p id={ids.hint("owner")} className={styles.hint}>
          {t("exceptions.edit.ownerHint")}
        </p>
        {fieldError("owner")}
      </div>
      <div>
        <label className={styles.label} htmlFor={ids.statement}>
          {t("exceptions.field.riskStatement")}
        </label>
        <textarea
          id={ids.statement}
          className={styles.textarea}
          rows={3}
          value={statement}
          maxLength={2000}
          disabled={locked}
          onChange={(event) => setStatement(event.target.value)}
          {...described("statement")}
        />
        {fieldError("statement")}
      </div>
      <fieldset className={styles.fieldset} disabled={locked} {...described("controls")}>
        <legend className={styles.legend}>{t("exceptions.field.controls")}</legend>
        {controls.map((control, index) => (
          <ControlRow
            key={index}
            index={index}
            control={control}
            removable={controls.length > 1}
            onChange={(next) =>
              setControls((rows) => rows.map((row, i) => (i === index ? next : row)))
            }
            onRemove={() => setControls((rows) => rows.filter((_, i) => i !== index))}
          />
        ))}
        <Button
          disabled={controls.length >= 20}
          onClick={() => setControls((rows) => [...rows, { description: "", controlId: null }])}
        >
          {t("exceptions.edit.addControl")}
        </Button>
        {fieldError("controls")}
      </fieldset>
      <div>
        <label className={styles.label} htmlFor={ids.expiry}>
          {t("exceptions.field.expiresAt")}
        </label>
        <input
          id={ids.expiry}
          type="datetime-local"
          className={styles.input}
          value={expiry}
          max={toLocalInputValue(lockedMax ?? latest)}
          onChange={(event) => setExpiry(event.target.value)}
          {...described("expiry", ids.hint("expiry"))}
        />
        <p id={ids.hint("expiry")} className={styles.hint}>
          {lockedMax !== undefined
            ? t("exceptions.edit.lockedExpiryHint", { current: formatDateTime(lockedMax, locale) })
            : t("exceptions.edit.expiryHint", { max: formatDateTime(latest, locale) })}
        </p>
        {fieldError("expiry")}
      </div>
      <fieldset className={styles.fieldset}>
        <legend className={styles.legend}>{t("exceptions.field.covered")}</legend>
        {covered.length === 0 ? (
          <p className={styles.muted}>{t("exceptions.covered.none")}</p>
        ) : (
          <ul className={styles.chips}>
            {covered.map((id) => (
              <li key={id} className={styles.chipRow}>
                <Chip shape="box">
                  <TicketRef ticketId={id} />
                </Chip>{" "}
                <Button
                  size="small"
                  aria-label={t("exceptions.edit.removeCovered", { ticketId: id })}
                  onClick={() => setCovered((list) => list.filter((item) => item !== id))}
                >
                  {t("findings.shared.remove")}
                </Button>
              </li>
            ))}
          </ul>
        )}
        {locked ? null : (
          <div>
            <label className={styles.label} htmlFor={ids.newCovered}>
              {t("exceptions.edit.addCovered")}
            </label>
            <div className={styles.actions}>
              <input
                id={ids.newCovered}
                className={styles.input}
                value={newCovered}
                autoComplete="off"
                onChange={(event) => setNewCovered(event.target.value)}
                {...described("covered", ids.hint("covered"))}
              />
              <Button onClick={addCovered} disabled={covered.length >= 50}>
                {t("exceptions.edit.addCoveredButton")}
              </Button>
            </div>
            <p id={ids.hint("covered")} className={styles.hint}>
              {t("exceptions.edit.coveredHint")}
            </p>
            {fieldError("covered")}
          </div>
        )}
      </fieldset>
      {message !== null ? (
        <p role="alert" className={styles.fieldError}>
          {message}
        </p>
      ) : null}
      <div className={styles.actions}>
        <Button variant="primary" type="submit" disabled={update.isPending}>
          {update.isPending ? t("findings.shared.saving") : t("exceptions.edit.save")}
        </Button>
        <Button onClick={() => onDone(false)}>{t("findings.shared.cancel")}</Button>
      </div>
    </form>
  );
}

function ControlRow({
  index,
  control,
  removable,
  onChange,
  onRemove,
}: {
  index: number;
  control: CompensatingControl;
  removable: boolean;
  onChange: (control: CompensatingControl) => void;
  onRemove: () => void;
}) {
  const t = useT();
  const baseId = useId();
  const number = index + 1;
  const name = t("exceptions.edit.controlRow", { number });
  return (
    <div className={`${styles.row} ${styles.grid}`} role="group" aria-label={name}>
      <div>
        <label className={styles.label} htmlFor={`${baseId}-description`}>
          {t("exceptions.field.controlDescription")}
        </label>
        <input
          id={`${baseId}-description`}
          className={styles.input}
          value={control.description}
          maxLength={500}
          onChange={(event) => onChange({ ...control, description: event.target.value })}
        />
      </div>
      <div>
        <label className={styles.label} htmlFor={`${baseId}-control`}>
          {t("exceptions.field.controlId")}
        </label>
        <input
          id={`${baseId}-control`}
          className={styles.input}
          value={control.controlId ?? ""}
          autoComplete="off"
          onChange={(event) => onChange({ ...control, controlId: event.target.value })}
        />
      </div>
      {removable ? (
        <div className={styles.actions}>
          <Button onClick={onRemove} aria-label={`${t("findings.shared.remove")} ${name}`}>
            {t("findings.shared.remove")}
          </Button>
        </div>
      ) : null}
    </div>
  );
}

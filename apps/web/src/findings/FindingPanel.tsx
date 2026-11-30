import { useQuery } from "@tanstack/react-query";
import { schemas, type EvidenceLink, type FindingDetailsUpdate } from "@vibesoar/contracts-ts";
import { useId, useState, type FormEvent } from "react";

import { useT } from "../i18n";
import { bevelRaised, mono } from "../styles/classes";
import { meQueryOptions } from "../ticket/queries";
import { Button } from "../ui";
import { findingQueryOptions, useUpdateFinding, type FindingDetails } from "./api";
import styles from "./shared.module.css";
import {
  DateTime,
  DueClock,
  fromLocalInputValue,
  Heading,
  LoadError,
  Loading,
  RefLink,
  toLocalInputValue,
  useNow,
  UserRef,
} from "./shared";
import { errorCode, errorStatus, mayWork, USER_ID_RE, type Ticket } from "./sharedApi";

/** States after which the details are fixed (`409 finding_closed`). */
const FINAL_STATES: ReadonlySet<string> = new Set(["verified", "closed"]);

export function findingErrorKey(error: unknown): string {
  const code = errorCode(error);
  if (code === "finding_closed") return "findings.error.closed";
  if (code === "details_missing") return "findings.error.detailsMissing";
  if (errorStatus(error) === 422 || code === "validation_failed") return "findings.error.invalid";
  if (errorStatus(error) === 403 || code === "forbidden") return "findings.shared.forbidden";
  return "findings.shared.failed";
}

/**
 * The finding panel on a SEC-FND work item: source, authority, reference, remediation
 * owner, due date with a due clock, evidence links, and an edit form for the team.
 */
export function FindingPanel({ ticket }: { ticket: Ticket }) {
  const t = useT();
  const titleId = useId();
  const details = useQuery(findingQueryOptions(ticket.id));
  const me = useQuery(meQueryOptions);
  const now = useNow();
  const [editing, setEditing] = useState(false);
  const [saved, setSaved] = useState(false);
  const final = FINAL_STATES.has(ticket.state);
  const canEdit = mayWork(me.data?.user, ticket) && !final;
  const missing = details.isError && errorStatus(details.error) === 404;

  return (
    <section className={`${styles.workPanel} ${bevelRaised}`} aria-labelledby={titleId}>
      <div className={styles.panelHeader}>
        <Heading level={2} id={titleId}>
          {t("findings.panel.title")}
        </Heading>
        {canEdit && details.data !== undefined && !editing ? (
          <Button
            onClick={() => {
              setSaved(false);
              setEditing(true);
            }}
          >
            {t("findings.edit.open")}
          </Button>
        ) : null}
      </div>
      {details.isPending ? <Loading /> : null}
      {missing ? <p className={styles.muted}>{t("findings.panel.missing")}</p> : null}
      {details.isError && !missing ? (
        <LoadError message={t("findings.panel.loadError")} onRetry={() => void details.refetch()} />
      ) : null}
      {details.data !== undefined ? (
        <>
          <FindingFacts details={details.data} state={ticket.state} now={now} />
          {saved ? (
            <p role="status" className={styles.success}>
              {t("findings.shared.saved")}
            </p>
          ) : null}
          {final && mayWork(me.data?.user, ticket) ? (
            <p className={styles.muted}>{t("findings.edit.closedHint")}</p>
          ) : null}
          {editing && canEdit ? (
            <FindingForm
              ticketId={ticket.id}
              details={details.data}
              onDone={(didSave) => {
                setEditing(false);
                setSaved(didSave);
              }}
            />
          ) : null}
        </>
      ) : null}
    </section>
  );
}

function stoppedLabel(state: string, t: (key: string) => string): string | undefined {
  if (state === "verified") return t("findings.clock.verified");
  if (state === "closed") return t("findings.clock.closed");
  return undefined;
}

function FindingFacts({
  details,
  state,
  now,
}: {
  details: FindingDetails;
  state: string;
  now: number;
}) {
  const t = useT();
  const evidence = details.evidenceRefs ?? [];
  return (
    <>
      <dl className={styles.facts}>
        <dt>{t("findings.field.source")}</dt>
        <dd>{t(`findings.source.${details.source}`)}</dd>
        {details.authority != null && details.authority !== "" ? (
          <>
            <dt>{t("findings.field.authority")}</dt>
            <dd>{details.authority}</dd>
          </>
        ) : null}
        <dt>{t("findings.field.reference")}</dt>
        <dd className={mono}>{details.reference}</dd>
        <dt>{t("findings.field.remediationOwner")}</dt>
        <dd>
          <UserRef userId={details.remediationOwnerId} />
        </dd>
        <dt>{t("findings.field.dueAt")}</dt>
        <dd>
          <span className={styles.clockLine}>
            <DateTime iso={details.dueAt} />
            <DueClock dueAt={details.dueAt} now={now} stoppedLabel={stoppedLabel(state, t)} />
          </span>
          {state === "risk_accepted" ? (
            <p className={styles.hint}>{t("findings.clock.riskAccepted")}</p>
          ) : null}
        </dd>
        <dt>{t("findings.field.evidence")}</dt>
        <dd>
          {evidence.length === 0 ? (
            <span className={styles.muted}>{t("findings.evidence.none")}</span>
          ) : (
            <ul className={styles.list} aria-label={t("findings.field.evidence")}>
              {evidence.map((link) => (
                <li key={`${link.ref}/${link.label}`}>
                  <RefLink refId={link.ref} label={link.label} />{" "}
                  <span className={styles.muted}>{link.ref}</span>
                </li>
              ))}
            </ul>
          )}
        </dd>
      </dl>
    </>
  );
}

interface FormErrors {
  reference?: string;
  owner?: string;
  dueAt?: string;
  evidence?: string;
}

function sameEvidence(a: readonly EvidenceLink[], b: readonly EvidenceLink[]): boolean {
  return a.length === b.length && a.every((x, i) => x.label === b[i]?.label && x.ref === b[i]?.ref);
}

function FindingForm({
  ticketId,
  details,
  onDone,
}: {
  ticketId: string;
  details: FindingDetails;
  onDone: (saved: boolean) => void;
}) {
  const t = useT();
  const baseId = useId();
  const update = useUpdateFinding(ticketId);
  const [reference, setReference] = useState(details.reference);
  const [owner, setOwner] = useState(details.remediationOwnerId);
  const [due, setDue] = useState(toLocalInputValue(details.dueAt));
  const [evidence, setEvidence] = useState<EvidenceLink[]>(details.evidenceRefs ?? []);
  const [errors, setErrors] = useState<FormErrors>({});
  const [message, setMessage] = useState<string | null>(null);

  const ids = {
    reference: `${baseId}-reference`,
    owner: `${baseId}-owner`,
    ownerHint: `${baseId}-owner-hint`,
    due: `${baseId}-due`,
    error: (name: string) => `${baseId}-${name}-error`,
  };

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setMessage(null);
    const found: FormErrors = {};
    const ref = reference.trim();
    if (ref === "" || ref.length > 100) found.reference = t("findings.invalid.reference");
    if (!USER_ID_RE.test(owner.trim())) found.owner = t("findings.invalid.owner");
    const dueAt = fromLocalInputValue(due);
    if (dueAt === undefined) found.dueAt = t("findings.invalid.dueAt");
    const links = evidence.map((e) => ({ label: e.label.trim(), ref: e.ref.trim() }));
    if (links.some((e) => e.label === "" || e.ref === "")) {
      found.evidence = t("findings.invalid.evidence");
    }
    setErrors(found);
    if (Object.keys(found).length > 0 || dueAt === undefined) return;

    const patch: FindingDetailsUpdate = {};
    if (ref !== details.reference) patch.reference = ref;
    if (owner.trim() !== details.remediationOwnerId) patch.remediationOwnerId = owner.trim();
    if (Date.parse(dueAt) !== Date.parse(details.dueAt)) patch.dueAt = dueAt;
    if (!sameEvidence(links, details.evidenceRefs ?? [])) patch.evidenceRefs = links;
    if (Object.keys(patch).length === 0) {
      setMessage(t("findings.shared.nothingChanged"));
      return;
    }
    const checked = schemas.UpdateFindingDetailsBody.safeParse(patch);
    if (!checked.success) {
      setMessage(t("findings.error.invalid"));
      return;
    }
    try {
      await update.mutateAsync(patch);
      onDone(true);
    } catch (error: unknown) {
      setMessage(t(findingErrorKey(error)));
    }
  };

  const errorProps = (name: keyof FormErrors) =>
    errors[name] === undefined
      ? {}
      : { "aria-invalid": true as const, "aria-describedby": ids.error(name) };

  return (
    <form className={styles.form} onSubmit={(event) => void submit(event)} noValidate>
      <Heading level={3}>{t("findings.edit.title")}</Heading>
      <p className={styles.muted}>{t("findings.edit.sourceFixed")}</p>
      <div className={styles.grid}>
        <div>
          <label className={styles.label} htmlFor={ids.reference}>
            {t("findings.field.reference")}
          </label>
          <input
            id={ids.reference}
            className={styles.input}
            value={reference}
            maxLength={100}
            onChange={(event) => setReference(event.target.value)}
            {...errorProps("reference")}
          />
          {errors.reference !== undefined ? (
            <p id={ids.error("reference")} className={styles.fieldError}>
              {errors.reference}
            </p>
          ) : null}
        </div>
        <div>
          <label className={styles.label} htmlFor={ids.owner}>
            {t("findings.field.remediationOwner")}
          </label>
          <input
            id={ids.owner}
            className={styles.input}
            value={owner}
            autoComplete="off"
            onChange={(event) => setOwner(event.target.value)}
            {...(errors.owner === undefined
              ? { "aria-describedby": ids.ownerHint }
              : {
                  "aria-invalid": true as const,
                  "aria-describedby": `${ids.ownerHint} ${ids.error("owner")}`,
                })}
          />
          <p id={ids.ownerHint} className={styles.hint}>
            {t("findings.edit.ownerHint")}
          </p>
          {errors.owner !== undefined ? (
            <p id={ids.error("owner")} className={styles.fieldError}>
              {errors.owner}
            </p>
          ) : null}
        </div>
        <div>
          <label className={styles.label} htmlFor={ids.due}>
            {t("findings.field.dueAt")}
          </label>
          <input
            id={ids.due}
            type="datetime-local"
            className={styles.input}
            value={due}
            onChange={(event) => setDue(event.target.value)}
            {...errorProps("dueAt")}
          />
          {errors.dueAt !== undefined ? (
            <p id={ids.error("dueAt")} className={styles.fieldError}>
              {errors.dueAt}
            </p>
          ) : null}
        </div>
      </div>
      <fieldset className={styles.fieldset} {...errorProps("evidence")}>
        <legend className={styles.legend}>{t("findings.field.evidence")}</legend>
        {evidence.map((link, index) => (
          <EvidenceRow
            key={index}
            index={index}
            link={link}
            onChange={(next) =>
              setEvidence((rows) => rows.map((row, i) => (i === index ? next : row)))
            }
            onRemove={() => setEvidence((rows) => rows.filter((_, i) => i !== index))}
          />
        ))}
        <Button
          onClick={() => setEvidence((rows) => [...rows, { label: "", ref: "" }])}
          disabled={evidence.length >= 50}
        >
          {t("findings.edit.addEvidence")}
        </Button>
        {errors.evidence !== undefined ? (
          <p id={ids.error("evidence")} className={styles.fieldError}>
            {errors.evidence}
          </p>
        ) : null}
      </fieldset>
      {message !== null ? (
        <p role="alert" className={styles.fieldError}>
          {message}
        </p>
      ) : null}
      <div className={styles.actions}>
        <Button variant="primary" type="submit" disabled={update.isPending}>
          {update.isPending ? t("findings.shared.saving") : t("findings.edit.save")}
        </Button>
        <Button onClick={() => onDone(false)}>{t("findings.shared.cancel")}</Button>
      </div>
    </form>
  );
}

function EvidenceRow({
  index,
  link,
  onChange,
  onRemove,
}: {
  index: number;
  link: EvidenceLink;
  onChange: (link: EvidenceLink) => void;
  onRemove: () => void;
}) {
  const t = useT();
  const baseId = useId();
  const number = index + 1;
  return (
    <div
      className={`${styles.row} ${styles.grid}`}
      role="group"
      aria-label={t("findings.edit.evidenceRow", { number })}
    >
      <div>
        <label className={styles.label} htmlFor={`${baseId}-label`}>
          {t("findings.edit.evidenceLabel")}
        </label>
        <input
          id={`${baseId}-label`}
          className={styles.input}
          value={link.label}
          maxLength={200}
          onChange={(event) => onChange({ ...link, label: event.target.value })}
        />
      </div>
      <div>
        <label className={styles.label} htmlFor={`${baseId}-ref`}>
          {t("findings.edit.evidenceRef")}
        </label>
        <input
          id={`${baseId}-ref`}
          className={styles.input}
          value={link.ref}
          maxLength={256}
          onChange={(event) => onChange({ ...link, ref: event.target.value })}
        />
      </div>
      <div className={styles.actions}>
        <Button
          onClick={onRemove}
          aria-label={`${t("findings.shared.remove")} ${t("findings.edit.evidenceRow", { number })}`}
        >
          {t("findings.shared.remove")}
        </Button>
      </div>
    </div>
  );
}

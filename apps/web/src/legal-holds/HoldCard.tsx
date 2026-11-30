import { Link } from "@tanstack/react-router";
import { useId, useState, type FormEvent } from "react";

import { DateTime, Heading, TicketRef } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { insiderRoutePaths, isInsiderCaseId } from "../insider/paths";
import { useDisplayName } from "../shell/people";
import { mono } from "../styles/classes";
import { Button, Chip, type ChipTone } from "../ui";
import {
  useAddTask,
  useConfirmTask,
  useDecideRelease,
  useRequestRelease,
  type HoldTask,
  type LegalHold,
} from "./api";
import {
  holdRefusal,
  mayDecideRelease,
  mayRequestRelease,
  worksHolds,
  type SessionUserLike,
} from "./model";
import styles from "./LegalHolds.module.css";

const SLUG_RE = /^[a-z][a-z0-9_-]{1,63}$/;
// eslint-disable-next-line no-control-regex -- the class names the control characters a field must not hold
const CONTROL_RE = /[\u0000-\u001f\u007f]/;

function line(text: string, max = 200): boolean {
  const value = text.trim();
  return value !== "" && value.length <= max && !CONTROL_RE.test(value);
}

function justification(text: string): boolean {
  const value = text.trim();
  return value.length >= 20 && value.length <= 2000 && !CONTROL_RE.test(value);
}

function statusTone(status: string): ChipTone {
  if (status === "released") return "neutral";
  if (status === "release_requested") return "warning";
  return "danger";
}

export function HeldTicketRef({ ticketId }: { ticketId: string }) {
  if (isInsiderCaseId(ticketId)) {
    return (
      <Link to={insiderRoutePaths.case} params={{ ticketId }} className={mono}>
        {ticketId}
      </Link>
    );
  }
  return <TicketRef ticketId={ticketId} />;
}

export function Refusal({ error }: { error: unknown }) {
  const t = useT();
  return (
    <p role="alert" className={shared.fieldError}>
      {holdRefusal(error, t)}
    </p>
  );
}

/**
 * One legal hold as Legal and internal audit see it (ADR 0029 IR7): Legal's reference and
 * reason, the held work items, what it holds (counts), the external holds (tasks) and the
 * release with four-eyes. Legal adds and confirms tasks, requests a release, and a second
 * person decides it; the auditor reads. Every value from the API is plain text.
 */
export function HoldCard({ hold, user }: { hold: LegalHold; user: SessionUserLike | undefined }) {
  const t = useT();
  const titleId = useId();
  const name = useDisplayName();
  const works = worksHolds(user) && hold.status !== "released";
  const counts = Object.entries(hold.objectCounts ?? {}).filter(([, n]) => typeof n === "number");
  return (
    <article className={styles.card} aria-labelledby={titleId} data-hold={hold.id}>
      <div className={styles.line}>
        <Heading level={3} id={titleId}>
          {t("legal-holds.hold", { id: hold.id })}
        </Heading>
        <Chip tone={statusTone(hold.status)}>{t(`legal-holds.status.${hold.status}`)}</Chip>
      </div>
      <dl className={styles.facts}>
        <dt>{t("legal-holds.field.reference")}</dt>
        <dd className={mono}>{hold.legalReference}</dd>
        <dt>{t("legal-holds.field.reason")}</dt>
        <dd className={styles.plain}>{hold.reason}</dd>
        <dt>{t("legal-holds.field.orderedBy")}</dt>
        <dd>{name(hold.orderedBy)}</dd>
        <dt>{t("legal-holds.field.ordered")}</dt>
        <dd>
          <DateTime iso={hold.orderedAt} />
        </dd>
        <dt>{t("legal-holds.field.tickets")}</dt>
        <dd className={styles.line}>
          {hold.ticketIds.map((id) => (
            <HeldTicketRef key={id} ticketId={id} />
          ))}
        </dd>
        {counts.length > 0 ? (
          <>
            <dt>{t("legal-holds.field.objects")}</dt>
            <dd>
              <ul className={styles.inline}>
                {counts.map(([kind, count]) => (
                  <li key={kind}>{t(`legal-holds.object.${kind}`, { count: count ?? 0 })}</li>
                ))}
              </ul>
            </dd>
          </>
        ) : null}
        {hold.releasedAt != null ? (
          <>
            <dt>{t("legal-holds.field.released")}</dt>
            <dd>
              <DateTime iso={hold.releasedAt} />
            </dd>
          </>
        ) : null}
      </dl>
      <Tasks hold={hold} works={works} />
      <Release hold={hold} user={user} />
    </article>
  );
}

function Tasks({ hold, works }: { hold: LegalHold; works: boolean }) {
  const t = useT();
  const tasks = hold.tasks ?? [];
  return (
    <div>
      <Heading level={4}>{t("legal-holds.tasks.title")}</Heading>
      {tasks.length === 0 ? (
        <p className={shared.muted}>{t("legal-holds.tasks.none")}</p>
      ) : (
        <ul className={styles.items} aria-label={t("legal-holds.tasks.title")}>
          {tasks.map((task) => (
            <TaskItem key={task.id} holdId={hold.id} task={task} works={works} />
          ))}
        </ul>
      )}
      {works ? <AddTask holdId={hold.id} /> : null}
    </div>
  );
}

function TaskItem({ holdId, task, works }: { holdId: string; task: HoldTask; works: boolean }) {
  const t = useT();
  const name = useDisplayName();
  const confirm = useConfirmTask(holdId);
  const [reference, setReference] = useState("");
  const [problem, setProblem] = useState(false);
  const confirmed = task.confirmedBy != null;
  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(false);
    if (!line(reference)) return setProblem(true);
    confirm.mutate({ taskId: task.id, body: { productReference: reference.trim(), note: "" } });
  };
  return (
    <li className={styles.item} data-task={task.id}>
      <span className={styles.line}>
        <span className={mono}>{task.product}</span>
        <span>{task.objectRef}</span>
        {confirmed ? (
          <Chip tone="success">
            {t("legal-holds.tasks.confirmed", {
              userId: name(task.confirmedBy ?? ""),
              reference: task.productReference ?? "",
            })}
          </Chip>
        ) : (
          <Chip tone="warning">{t("legal-holds.tasks.open")}</Chip>
        )}
      </span>
      {!confirmed && works ? (
        <form
          className={styles.inlineForm}
          onSubmit={submit}
          aria-label={t("legal-holds.tasks.confirm")}
        >
          <label>
            <span className={shared.label}>{t("legal-holds.tasks.productReference")}</span>
            <input
              className={shared.input}
              value={reference}
              maxLength={200}
              onChange={(e) => setReference(e.target.value)}
            />
          </label>
          <Button type="submit" size="small" disabled={confirm.isPending}>
            {t("legal-holds.tasks.confirm")}
          </Button>
          {problem ? (
            <p role="alert" className={shared.fieldError}>
              {t("legal-holds.tasks.confirmInvalid")}
            </p>
          ) : null}
          {confirm.isError ? <Refusal error={confirm.error} /> : null}
        </form>
      ) : null}
    </li>
  );
}

function AddTask({ holdId }: { holdId: string }) {
  const t = useT();
  const id = useId();
  const add = useAddTask(holdId);
  const [product, setProduct] = useState("");
  const [objectRef, setObjectRef] = useState("");
  const [problem, setProblem] = useState(false);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(false);
    if (!SLUG_RE.test(product.trim()) || !line(objectRef)) return setProblem(true);
    add.mutate(
      { product: product.trim(), objectRef: objectRef.trim() },
      {
        onSuccess: () => {
          setProduct("");
          setObjectRef("");
        },
      },
    );
  };
  return (
    <form className={shared.form} onSubmit={submit} aria-label={t("legal-holds.tasks.add")}>
      <div className={shared.grid}>
        <div>
          <label>
            <span className={shared.label}>{t("legal-holds.tasks.product")}</span>
            <input
              className={shared.input}
              value={product}
              aria-describedby={`${id}-product`}
              onChange={(e) => setProduct(e.target.value)}
            />
          </label>
          <span id={`${id}-product`} className={shared.hint}>
            {t("legal-holds.tasks.productHint")}
          </span>
        </div>
        <label>
          <span className={shared.label}>{t("legal-holds.tasks.object")}</span>
          <input
            className={shared.input}
            value={objectRef}
            maxLength={200}
            onChange={(e) => setObjectRef(e.target.value)}
          />
        </label>
      </div>
      {problem ? (
        <p role="alert" className={shared.fieldError}>
          {t("legal-holds.tasks.invalid")}
        </p>
      ) : null}
      {add.isError ? <Refusal error={add.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" disabled={add.isPending}>
          {add.isPending ? t("legal-holds.saving") : t("legal-holds.tasks.add")}
        </Button>
      </div>
    </form>
  );
}

function Release({ hold, user }: { hold: LegalHold; user: SessionUserLike | undefined }) {
  const t = useT();
  const name = useDisplayName();
  const release = hold.release;
  return (
    <div data-testid="hold-release">
      <Heading level={4}>{t("legal-holds.release.title")}</Heading>
      {release != null ? (
        <>
          <p className={styles.line}>
            <span>
              {t("legal-holds.release.requestedBy", { userId: name(release.requestedBy) })}
            </span>
            <DateTime iso={release.requestedAt} />
          </p>
          <p className={styles.plain}>{release.reason}</p>
          {release.decision != null && release.decidedBy != null ? (
            <p className={styles.line}>
              <span>
                {t(`legal-holds.release.decided.${release.decision}`, {
                  userId: name(release.decidedBy),
                })}
              </span>
              <DateTime iso={release.decidedAt} />
            </p>
          ) : (
            <p className={shared.muted}>{t("legal-holds.release.waits")}</p>
          )}
        </>
      ) : null}
      {mayDecideRelease(user, hold) ? <DecideRelease holdId={hold.id} /> : null}
      {mayRequestRelease(user, hold) ? <RequestRelease holdId={hold.id} /> : null}
    </div>
  );
}

function RequestRelease({ holdId }: { holdId: string }) {
  const t = useT();
  const request = useRequestRelease(holdId);
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [problem, setProblem] = useState(false);
  if (!open) {
    return <Button onClick={() => setOpen(true)}>{t("legal-holds.release.request")}</Button>;
  }
  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(false);
    if (!justification(reason)) return setProblem(true);
    request.mutate({ reason: reason.trim() }, { onSuccess: () => setOpen(false) });
  };
  return (
    <form className={shared.form} onSubmit={submit} aria-label={t("legal-holds.release.request")}>
      <label>
        <span className={shared.label}>{t("legal-holds.release.reason")}</span>
        <input
          className={shared.input}
          value={reason}
          maxLength={2000}
          onChange={(e) => setReason(e.target.value)}
        />
      </label>
      {problem ? (
        <p role="alert" className={shared.fieldError}>
          {t("legal-holds.release.reasonInvalid")}
        </p>
      ) : null}
      {request.isError ? <Refusal error={request.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" variant="primary" disabled={request.isPending}>
          {request.isPending ? t("legal-holds.saving") : t("legal-holds.release.request")}
        </Button>
        <Button onClick={() => setOpen(false)}>{t("legal-holds.cancel")}</Button>
      </div>
    </form>
  );
}

function DecideRelease({ holdId }: { holdId: string }) {
  const t = useT();
  const id = useId();
  const decide = useDecideRelease(holdId);
  const [note, setNote] = useState("");
  const valid = note.trim() === "" || line(note, 500);
  const send = (decision: "approve" | "reject") => {
    if (valid) decide.mutate({ decision, note: note.trim() });
  };
  return (
    <div role="group" aria-label={t("legal-holds.release.decide")} className={shared.form}>
      <label htmlFor={`${id}-note`}>
        <span className={shared.label}>{t("legal-holds.release.note")}</span>
      </label>
      <input
        id={`${id}-note`}
        className={shared.input}
        value={note}
        maxLength={500}
        onChange={(e) => setNote(e.target.value)}
      />
      <div className={shared.actions}>
        <Button
          variant="primary"
          disabled={decide.isPending || !valid}
          onClick={() => send("approve")}
        >
          {t("legal-holds.release.approve")}
        </Button>
        <Button disabled={decide.isPending || !valid} onClick={() => send("reject")}>
          {t("legal-holds.release.reject")}
        </Button>
      </div>
      {decide.isError ? <Refusal error={decide.error} /> : null}
    </div>
  );
}

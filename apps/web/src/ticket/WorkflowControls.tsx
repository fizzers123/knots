import { useQuery } from "@tanstack/react-query";
import { useId, useState, type FormEvent } from "react";

import { useT } from "../i18n";
import { Button } from "../ui";
import { ApiError } from "../shell/api";
import { label } from "./format";
import { Dialog, ReasonField } from "./Dialog";
import { isMasked } from "./masked";
import {
  ResolveStepError,
  SeverityNoteError,
  useChangeSeverity,
  useResolveTicket,
  useTransitionTicket,
} from "./mutations";
import { meQueryOptions } from "./queries";
import styles from "./TicketPage.module.css";
import { PRIORITIES, type Priority, type Ticket, type Workflow } from "./types";
import {
  allowedNextStates,
  allowedSeverities,
  isClosedState,
  isDowngrade,
  resolvePath,
  visibleTransitions,
} from "./workflow";

/** Longest note accepted (the comment and transition note limit of the contract). */
const NOTE_MAX = 20_000;

function errorKey(error: unknown): string {
  if (error instanceof ApiError && error.code === "invalid_transition") {
    return "ticket.workflow.invalidTransition";
  }
  if (error instanceof ApiError && (error.status === 403 || error.code === "forbidden")) {
    return "ticket.workflow.forbidden";
  }
  return "ticket.workflow.failed";
}

/** Roles with `ticket.transition` and `ticket.update` in vibesoar_policy (scope WORK). */
const WORKING_ROLES: ReadonlySet<string> = new Set([
  "analyst_l1",
  "analyst_l2",
  "incident_responder",
  "soc_lead",
]);

export interface Me {
  id: string;
  roles: readonly string[];
  groupIds?: readonly string[] | undefined;
}

/**
 * Mirrors `can(ticket.transition)` / `can(ticket.update)`: a working role, and the ticket
 * is in one of the caller's groups or assigned to them. Unknown (loading, failed) means
 * no controls; the API decides anyway.
 */
export function mayWorkTicket(me: Me | undefined, ticket: Ticket): boolean {
  if (me === undefined || !me.roles.some((role) => WORKING_ROLES.has(role))) return false;
  return (
    (ticket.assignmentGroupId != null && (me.groupIds ?? []).includes(ticket.assignmentGroupId)) ||
    (ticket.assigneeId !== null && ticket.assigneeId !== undefined && ticket.assigneeId === me.id)
  );
}

export interface WorkflowControlsProps {
  ticket: Ticket;
  workflow: Workflow | undefined;
  /** listWorkflows is still loading. */
  loading: boolean;
}

/**
 * State and severity changes. Options come from the ticket's workflow (`listWorkflows`):
 * only the states one transition away, and no severity change once the workflow ended.
 * The API checks again and answers 409 invalid_transition if the ticket moved on.
 * The controls show only to callers who may change the ticket (``mayWorkTicket``): the
 * auditor, approvers and platform admins read the ticket without them (NFR-04).
 */
export function WorkflowControls({ ticket, workflow, loading }: WorkflowControlsProps) {
  const t = useT();
  const me = useQuery(meQueryOptions);
  if (!mayWorkTicket(me.data?.user, ticket)) return null;
  if (workflow === undefined) {
    return (
      <p className={styles.muted} role={loading ? "status" : undefined}>
        {t(loading ? "ticket.workflow.loading" : "ticket.workflow.unavailable")}
      </p>
    );
  }
  return (
    <div className={styles.workflow}>
      <StateButtons ticket={ticket} workflow={workflow} />
      {isMasked(ticket, "priority") ? null : (
        <SeverityForm
          ticket={ticket}
          options={allowedSeverities(workflow, ticket).length === 0 ? [] : PRIORITIES}
        />
      )}
    </div>
  );
}

/**
 * Closing the work item asks first (with an optional note); a step forward inside the
 * workflow is one click.
 */
function StateButtons({ ticket, workflow }: { ticket: Ticket; workflow: Workflow }) {
  const t = useT();
  const transition = useTransitionTicket(ticket.id);
  const resolve = useResolveTicket(ticket.id);
  const [dialog, setDialog] = useState<readonly string[] | undefined>(undefined);
  const targets = visibleTransitions(workflow, ticket);
  const path = resolvePath(workflow, ticket);
  const pending = transition.isPending || resolve.isPending;

  if (allowedNextStates(workflow, ticket.state).length === 0) {
    return <p className={styles.muted}>{t("ticket.workflow.noTransitions")}</p>;
  }
  if (targets.length === 0) {
    return <p className={styles.muted}>{t("ticket.workflow.ownForm")}</p>;
  }

  const stateLabel = (state: string) => label(t, "state", state);
  const resolveError = resolve.error instanceof ResolveStepError ? resolve.error : undefined;

  return (
    <div className={styles.stateButtons}>
      <div role="group" aria-label={t("ticket.workflow.group")} className={styles.buttonRow}>
        {targets.map((state) => (
          <Button
            key={state}
            variant={isClosedState(workflow, state) ? "default" : "primary"}
            disabled={pending}
            onClick={() => {
              resolve.reset();
              if (isClosedState(workflow, state)) setDialog([state]);
              else transition.mutate(state);
            }}
          >
            {t("ticket.workflow.moveToState", { state: stateLabel(state) })}
          </Button>
        ))}
        {path.length > 1 ? (
          <Button
            disabled={pending}
            onClick={() => {
              transition.reset();
              setDialog(path);
            }}
          >
            {t("ticket.workflow.resolve", { state: stateLabel(path[path.length - 1] ?? "") })}
          </Button>
        ) : null}
      </div>
      {transition.isError ? (
        <p role="alert" className={styles.errorText}>
          {t(errorKey(transition.error))}
        </p>
      ) : null}
      {resolveError !== undefined ? (
        <p role="alert" className={styles.errorText}>
          {t("ticket.workflow.resolveStopped", {
            state: stateLabel(resolveError.failed),
            reason: t(errorKey(resolveError.cause)),
          })}
          {resolveError.done.length > 0
            ? ` ${t("ticket.workflow.resolveSaved", {
                states: resolveError.done.map(stateLabel).join(", "),
              })}`
            : null}
        </p>
      ) : resolve.isError ? (
        <p role="alert" className={styles.errorText}>
          {t("ticket.workflow.failed")}
        </p>
      ) : null}
      {dialog === undefined ? null : (
        <TransitionDialog
          ticket={ticket}
          path={dialog}
          pending={resolve.isPending}
          onClose={() => setDialog(undefined)}
          onSubmit={(noteMd) =>
            resolve.mutate(
              { path: dialog, ...(noteMd === "" ? {} : { noteMd }) },
              { onSettled: () => setDialog(undefined) },
            )
          }
        />
      )}
    </div>
  );
}

/** Confirms closing the work item: one step, or "Resolve…" through every remaining step. */
function TransitionDialog(props: {
  ticket: Ticket;
  path: readonly string[];
  pending: boolean;
  onClose: () => void;
  onSubmit: (noteMd: string) => void;
}) {
  const { ticket, path, pending, onClose, onSubmit } = props;
  const t = useT();
  const [note, setNote] = useState("");
  const final = label(t, "state", path[path.length - 1] ?? "");
  const several = path.length > 1;
  return (
    <Dialog
      title={t(several ? "ticket.resolve.title" : "ticket.close.title", {
        ticketId: ticket.id,
        state: final,
      })}
      description={
        several ? (
          <>
            <p>{t("ticket.resolve.body", { count: path.length })}</p>
            <ol className={styles.stepList}>
              {path.map((state) => (
                <li key={state}>{label(t, "state", state)}</li>
              ))}
            </ol>
          </>
        ) : (
          <p>{t("ticket.close.body", { state: final })}</p>
        )
      }
      submitLabel={t("ticket.workflow.moveToState", { state: final })}
      pending={pending}
      onClose={onClose}
      onSubmit={() => onSubmit(note.trim())}
    >
      <ReasonField
        label={t("ticket.resolve.note")}
        hint={t("ticket.resolve.noteHint")}
        value={note}
        maxLength={NOTE_MAX}
        required={false}
        onChange={setNote}
      />
    </Dialog>
  );
}

/** The control starts on the current severity: nothing changes until another one is chosen. */
function SeverityForm({ ticket, options }: { ticket: Ticket; options: readonly Priority[] }) {
  const t = useT();
  const id = useId();
  const change = useChangeSeverity(ticket.id);
  const current = ticket.priority ?? undefined;
  const [choice, setChoice] = useState<Priority | undefined>(undefined);
  const [confirming, setConfirming] = useState(false);
  const [reason, setReason] = useState("");
  const value = choice !== undefined && options.includes(choice) ? choice : current;

  if (options.length === 0) {
    return <p className={styles.muted}>{t("ticket.workflow.severityLocked")}</p>;
  }

  const reset = () => {
    setChoice(undefined);
    setConfirming(false);
    setReason("");
  };

  function submit(event: FormEvent) {
    event.preventDefault();
    if (value === undefined || value === current) return;
    if (isDowngrade(current, value)) {
      setConfirming(true);
      return;
    }
    change.mutate({ priority: value }, { onSuccess: reset });
  }

  const from = current === undefined ? "" : label(t, "priority", current);
  const to = value === undefined ? "" : label(t, "priority", value);

  return (
    <>
      <form className={styles.inlineForm} onSubmit={submit}>
        <label htmlFor={`${id}-severity`}>{t("ticket.workflow.severityTo")}</label>
        <select
          id={`${id}-severity`}
          value={value ?? ""}
          onChange={(event) => {
            const next = options.find((p) => p === event.target.value);
            if (next !== undefined) setChoice(next);
          }}
          disabled={change.isPending}
        >
          {current === undefined ? (
            <option value="" disabled>
              {t("ticket.workflow.severityChoose")}
            </option>
          ) : null}
          {options.map((priority) => (
            <option key={priority} value={priority}>
              {label(t, "priority", priority)}
            </option>
          ))}
        </select>
        <Button
          type="submit"
          variant="primary"
          disabled={change.isPending || value === undefined || value === current}
        >
          {t("ticket.workflow.changeSeverity")}
        </Button>
        {change.isError ? (
          <p role="alert" className={styles.errorText}>
            {t(
              change.error instanceof SeverityNoteError
                ? "ticket.workflow.severityNoteFailed"
                : errorKey(change.error),
            )}
          </p>
        ) : null}
      </form>
      {confirming && value !== undefined ? (
        <Dialog
          title={t("ticket.severity.downgradeTitle", { from, to })}
          description={<p>{t("ticket.severity.downgradeBody", { from, to })}</p>}
          submitLabel={t("ticket.severity.downgradeSubmit", { to })}
          pending={change.isPending}
          canSubmit={reason.trim() !== ""}
          onClose={() => setConfirming(false)}
          onSubmit={() =>
            change.mutate(
              {
                priority: value,
                noteMd: t("ticket.severity.downgradeNote", { from, to, reason: reason.trim() }),
              },
              { onSuccess: reset, onError: () => setConfirming(false) },
            )
          }
        >
          <ReasonField
            label={t("ticket.severity.reason")}
            hint={t("ticket.severity.reasonHint")}
            value={reason}
            maxLength={NOTE_MAX - 200}
            onChange={setReason}
          />
        </Dialog>
      ) : null}
    </>
  );
}

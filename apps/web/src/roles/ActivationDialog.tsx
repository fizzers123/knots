import { useRouterState } from "@tanstack/react-router";
import { useEffect, useId, useRef, useState, type FormEvent, type KeyboardEvent } from "react";

import type { Session } from "../home/queries";
import { useLocale, useT } from "../i18n";
import {
  bevelRaised,
  bevelSunken,
  bevelWell,
  titlebar,
  titlebarActive,
  windowFace,
} from "../styles/classes";
import { Button, buttonClassName, WindowIcon } from "../ui";
import {
  DEFAULT_STEP_UP_PATH,
  RoleChangeError,
  roleErrorKey,
  stepUpHref,
  useActivateRole,
} from "./api";
import {
  JUSTIFICATION_MAX,
  conflictRule,
  conflictsInSession,
  durationLabel,
  durationOptions,
  eligibleRoles,
  isAlwaysActive,
  activeRoleNames,
  justificationProblem,
  needsStepUp,
  oneLine,
  roleLabelKey,
  rule,
  ticketProblem,
  type RoleName,
} from "./model";
import { clearPending, savePending, type PendingActivation } from "./pending";
import styles from "./Roles.module.css";

export interface ActivationDialogProps {
  session: Session;
  /** The role picked in the switcher; the first one that can be activated otherwise. */
  initialRole?: RoleName | undefined;
  /** Back from the step-up: the values entered before, sent again once. */
  resume?: PendingActivation | undefined;
  onClose: () => void;
  onActivated: (role: RoleName) => void;
}

const FOCUSABLE =
  "a[href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), button:not(:disabled)";

/** Roles this session can switch on now (eligible, not active, not always on). */
export function activatable(session: Session): RoleName[] {
  const active = new Set(activeRoleNames(session));
  return eligibleRoles(session).filter(
    (role) => !active.has(role) && !isAlwaysActive(session, role) && rule(session, role) !== null,
  );
}

/** "Approver and SOC lead", in the current locale. */
export function useRoleList(): (roles: readonly RoleName[]) => string {
  const t = useT();
  const locale = useLocale();
  return (roles) =>
    new Intl.ListFormat(locale, { type: "conjunction" }).format(
      roles.map((role) => t(roleLabelKey(role))),
    );
}

/**
 * "Activate a role" (LV-041): role, time box, one-line justification and an optional work
 * item. A privileged role needs a fresh sign-in (R2): the dialog keeps what was entered
 * (./pending.ts), sends the person through the API's step-up and, back on the page,
 * retries once by itself. When the step-up is known beforehand the dialog goes there
 * first, since the API would refuse anyway. Nothing here is bound to a key; only the
 * Activate button sends. It is a modal window (ADR 0020 U1): the active green bar, no
 * window controls.
 */
export function ActivationDialog({
  session,
  initialRole,
  resume,
  onClose,
  onActivated,
}: ActivationDialogProps) {
  const t = useT();
  const list = useRoleList();
  const id = useId();
  const ref = useRef<HTMLDivElement>(null);
  const stepUpLink = useRef<HTMLAnchorElement>(null);
  const here = useRouterState({ select: (state) => state.location.href });
  const choices = activatable(session);
  const startRole = resume?.role ?? initialRole ?? choices[0];
  const [role, setRole] = useState<RoleName | undefined>(startRole);
  const roleRule = role === undefined ? null : rule(session, role);
  const [duration, setDuration] = useState<number>(
    resume?.durationMinutes ?? roleRule?.defaultDurationMinutes ?? 480,
  );
  const [justification, setJustification] = useState(resume?.justification ?? "");
  const [ticket, setTicket] = useState(resume?.ticketId ?? "");
  const [submitted, setSubmitted] = useState(false);
  const [stepUp, setStepUp] = useState<string | undefined>(undefined);
  const activate = useActivateRole();
  const resentAfterStepUp = useRef(false);

  const conflicts = role === undefined ? [] : conflictsInSession(session, role);
  const justificationError = justificationProblem(justification);
  const ticketError = ticketProblem(ticket);
  const canSend = role !== undefined && roleRule !== null && conflicts.length === 0;

  const send = (now: number) => {
    if (role === undefined || roleRule === null) return;
    const body = {
      role,
      durationMinutes: duration,
      justification: oneLine(justification),
      ...(ticket.trim() === "" ? {} : { ticketId: ticket.trim().toUpperCase() }),
    };
    const pending: PendingActivation = {
      role,
      durationMinutes: duration,
      justification: body.justification,
      ...(body.ticketId === undefined ? {} : { ticketId: body.ticketId }),
      savedAt: now,
    };
    const stepUpKnownBeforehand = needsStepUp(session, role, now);
    if (stepUpKnownBeforehand) {
      savePending(pending);
      setStepUp(DEFAULT_STEP_UP_PATH);
      return;
    }
    activate.mutate(body, {
      onSuccess: () => {
        clearPending();
        onActivated(role);
      },
      onError: (error) => {
        if (error instanceof RoleChangeError && error.isStepUp) {
          savePending(pending);
          setStepUp(error.stepUpUrl ?? DEFAULT_STEP_UP_PATH);
        }
      },
    });
  };

  useEffect(() => {
    if (resume === undefined || resentAfterStepUp.current) return;
    resentAfterStepUp.current = true;
    send(Date.now());
    // eslint-disable-next-line react-hooks/exhaustive-deps -- only on mount: `send` reads the state the dialog started with
  }, []);

  useEffect(() => {
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    ref.current?.querySelector<HTMLElement>("select, input")?.focus();
    return () => previous?.focus();
  }, []);

  useEffect(() => {
    if (stepUp !== undefined) stepUpLink.current?.focus();
  }, [stepUp]);

  const close = () => {
    clearPending();
    onClose();
  };

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape") {
      event.stopPropagation();
      close();
      return;
    }
    if (event.key !== "Tab" || ref.current === null) return;
    const focusable = [...ref.current.querySelectorAll<HTMLElement>(FOCUSABLE)];
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (first === undefined || last === undefined) return;
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setSubmitted(true);
    if (activate.isPending || !canSend) return;
    if (justificationError !== undefined || ticketError !== undefined) return;
    send(Date.now());
  };

  const titleId = `${id}-title`;
  const descriptionId = `${id}-description`;
  const roleId = `${id}-role`;
  const durationId = `${id}-duration`;
  const justificationId = `${id}-justification`;
  const ticketId = `${id}-ticket`;
  const roleName = role === undefined ? "" : t(roleLabelKey(role));
  const error = activate.error;
  const showJustificationError = submitted && justificationError !== undefined;
  const showTicketError = submitted && ticketError !== undefined;
  const ruleOfConflict = role === undefined ? undefined : conflictRule(session, role);

  return (
    <div className={styles.backdrop}>
      <div
        ref={ref}
        className={`${windowFace} ${bevelRaised} ${styles.dialog}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descriptionId}
        onKeyDown={onKeyDown}
      >
        <div className={`${titlebar} ${titlebarActive}`}>
          <WindowIcon kind="key" className={styles.dialogIcon} />
          <h2 id={titleId} className={styles.dialogTitle}>
            {t("roles.dialog.title")}
          </h2>
        </div>
        <div className={`${bevelWell} ${styles.dialogBody}`}>
          <p id={descriptionId} className={styles.muted}>
            {t("roles.dialog.description")}
          </p>
          {stepUp !== undefined && role !== undefined ? (
            <div className={styles.stepUp} role="group" aria-labelledby={`${id}-stepup`}>
              <p id={`${id}-stepup`} className={styles.stepUpTitle}>
                {t("roles.stepUp.title")}
              </p>
              <p id={`${id}-stepup-body`} className={styles.muted}>
                {t("roles.stepUp.body", { role: roleName })}
              </p>
              <div className={styles.actions}>
                <Button onClick={close}>{t("roles.dialog.cancel")}</Button>
                <a
                  ref={stepUpLink}
                  className={buttonClassName("primary")}
                  href={stepUpHref(stepUp, here)}
                  aria-describedby={`${id}-stepup-body`}
                >
                  {t("roles.stepUp.action")}
                </a>
              </div>
            </div>
          ) : choices.length === 0 && resume === undefined ? (
            <>
              <p>{t("roles.dialog.noRoles")}</p>
              <div className={styles.actions}>
                <Button onClick={close}>{t("roles.dialog.cancel")}</Button>
              </div>
            </>
          ) : (
            <form noValidate onSubmit={submit}>
              {resume !== undefined && activate.isPending ? (
                <p role="status" className={styles.notice}>
                  {t("roles.dialog.resuming", { role: roleName })}
                </p>
              ) : null}
              <div className={styles.field}>
                <label htmlFor={roleId}>{t("roles.dialog.role")}</label>
                <select
                  id={roleId}
                  className={`${bevelSunken} ${styles.input}`}
                  value={role ?? ""}
                  aria-describedby={conflicts.length > 0 ? `${id}-conflict` : undefined}
                  onChange={(event) => {
                    const next = choices.find(
                      (candidate) => candidate === event.currentTarget.value,
                    );
                    if (next === undefined) return;
                    setRole(next);
                    const nextRule = rule(session, next);
                    if (nextRule !== null) setDuration(nextRule.defaultDurationMinutes);
                    activate.reset();
                  }}
                >
                  {(role !== undefined && !choices.includes(role)
                    ? [role, ...choices]
                    : choices
                  ).map((candidate) => (
                    <option key={candidate} value={candidate}>
                      {t(roleLabelKey(candidate))}
                    </option>
                  ))}
                </select>
                {conflicts.length > 0 && role !== undefined ? (
                  <p id={`${id}-conflict`} className={styles.warning}>
                    {t(`roles.conflict.${ruleOfConflict ?? "other"}`, {
                      role: roleName,
                      conflicts: list(conflicts),
                    })}
                  </p>
                ) : null}
                {role !== undefined && roleRule?.stepUpRequired === true ? (
                  <p className={styles.muted}>{t("roles.dialog.stepUpNote", { role: roleName })}</p>
                ) : null}
              </div>
              {roleRule !== null ? (
                <div className={styles.field}>
                  <label htmlFor={durationId}>{t("roles.dialog.duration")}</label>
                  <select
                    id={durationId}
                    className={`${bevelSunken} ${styles.input}`}
                    value={String(duration)}
                    aria-describedby={`${durationId}-hint`}
                    onChange={(event) => setDuration(Number(event.currentTarget.value))}
                  >
                    {durationOptions(roleRule).map((minutes) => {
                      const label = durationLabel(minutes);
                      const text = t(label.key, label.params);
                      return (
                        <option key={minutes} value={String(minutes)}>
                          {minutes === roleRule.defaultDurationMinutes
                            ? t("roles.dialog.durationDefault", { label: text })
                            : text}
                        </option>
                      );
                    })}
                  </select>
                  <p id={`${durationId}-hint`} className={styles.muted}>
                    {(() => {
                      const max = durationLabel(roleRule.maxDurationMinutes);
                      return t("roles.dialog.durationHint", { max: t(max.key, max.params) });
                    })()}
                  </p>
                </div>
              ) : null}
              <div className={styles.field}>
                <label htmlFor={justificationId}>{t("roles.dialog.justification")}</label>
                <input
                  id={justificationId}
                  className={`${bevelSunken} ${styles.input}`}
                  value={justification}
                  maxLength={JUSTIFICATION_MAX}
                  required
                  aria-required="true"
                  aria-invalid={showJustificationError}
                  aria-describedby={
                    showJustificationError
                      ? `${justificationId}-error ${justificationId}-hint`
                      : `${justificationId}-hint`
                  }
                  onChange={(event) => setJustification(event.currentTarget.value)}
                />
                <p id={`${justificationId}-hint`} className={styles.muted}>
                  {t("roles.dialog.justificationHint")}
                </p>
                {showJustificationError ? (
                  <p id={`${justificationId}-error`} className={styles.error}>
                    {t(justificationError)}
                  </p>
                ) : null}
              </div>
              <div className={styles.field}>
                <label htmlFor={ticketId}>{t("roles.dialog.ticket")}</label>
                <input
                  id={ticketId}
                  className={`${bevelSunken} ${styles.input}`}
                  value={ticket}
                  maxLength={24}
                  autoComplete="off"
                  spellCheck={false}
                  aria-invalid={showTicketError}
                  aria-describedby={
                    showTicketError ? `${ticketId}-error ${ticketId}-hint` : `${ticketId}-hint`
                  }
                  onChange={(event) => setTicket(event.currentTarget.value)}
                />
                <p id={`${ticketId}-hint`} className={styles.muted}>
                  {t("roles.dialog.ticketHint")}
                </p>
                {showTicketError ? (
                  <p id={`${ticketId}-error`} className={styles.error}>
                    {t(ticketError)}
                  </p>
                ) : null}
              </div>
              {error !== null && !(error instanceof RoleChangeError && error.isStepUp) ? (
                <p className={styles.error} role="alert">
                  {(() => {
                    const max =
                      error instanceof RoleChangeError && error.maxDurationMinutes !== undefined
                        ? durationLabel(error.maxDurationMinutes)
                        : roleRule === null
                          ? undefined
                          : durationLabel(roleRule.maxDurationMinutes);
                    return t(roleErrorKey(error), {
                      role: roleName,
                      conflicts:
                        error instanceof RoleChangeError && error.conflictsWith.length > 0
                          ? list(error.conflictsWith)
                          : list(conflicts),
                      max: max === undefined ? "" : t(max.key, max.params),
                    });
                  })()}
                </p>
              ) : null}
              <div className={styles.actions}>
                <Button onClick={close}>{t("roles.dialog.cancel")}</Button>
                <Button type="submit" variant="primary" disabled={activate.isPending || !canSend}>
                  {activate.isPending ? t("roles.dialog.pending") : t("roles.dialog.submit")}
                </Button>
              </div>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}

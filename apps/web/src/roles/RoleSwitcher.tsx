import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useEffect, useId, useRef, useState, type KeyboardEvent } from "react";

import { meQueryOptions, type Session } from "../home/queries";
import { useT } from "../i18n";
import { useDateTimeFormat } from "../shell/format";
import { bevelButton, bevelRaised, visuallyHidden } from "../styles/classes";
import { Button } from "../ui";
import { RoleChangeError, roleErrorKey, stepUpHref, useDeactivateRole } from "./api";
import { ActivationDialog, activatable, useRoleList } from "./ActivationDialog";
import { useExpiryRefetch, useNow, useRoleChanges, type RoleChange } from "./hooks";
import {
  activeRoles,
  conflictRule,
  conflictsInSession,
  needsActivation,
  nextExpiry,
  roleLabelKey,
  rule,
  timeLeft,
  workingAs,
  type RoleName,
} from "./model";
import { roleRoutePaths } from "./paths";
import { forgetPendingOnLoad, pendingOnLoad, type PendingActivation } from "./pending";
import styles from "./Roles.module.css";

interface DialogState {
  role?: RoleName | undefined;
  resume?: PendingActivation | undefined;
}

function changeMessage(change: RoleChange, list: (roles: readonly RoleName[]) => string) {
  const roles = list(change.roles);
  switch (change.kind) {
    case "added":
      return { key: "roles.switcher.activated", params: { role: roles } };
    case "expired":
      return { key: "roles.switcher.expired", params: { roles } };
    case "dropped":
      return { key: "roles.switcher.dropped", params: { roles } };
  }
}

/**
 * The top bar's "Working as: SOC L2 · 6 h left ▾" (LV-041). It opens a panel with the
 * active roles (time left, Deactivate) and the eligible ones (Activate…, with the step-up
 * and conflict hints). A role change replaces the session in the cache and refreshes
 * every view; the expiry of a time box is noticed at the moment it passes. No key is
 * bound to any of this: activation always goes through the dialog's button.
 */
export function RoleSwitcher() {
  const me = useQuery(meQueryOptions);
  if (me.data === undefined) return null;
  return <Switcher session={me.data} />;
}

/**
 * A click outside closes the panel, like any disclosure. Escape closes it wherever focus is
 * inside it or on its button, and also when focus has left it (a Deactivate button that
 * went away).
 */
function Switcher({ session }: { session: Session }) {
  const t = useT();
  const list = useRoleList();
  const time = useDateTimeFormat("time");
  const id = useId();
  const panelId = `${id}-panel`;
  const titleId = `${id}-title`;
  const buttonRef = useRef<HTMLButtonElement>(null);
  const rootRef = useRef<HTMLDivElement>(null);
  const now = useNow();
  const [open, setOpen] = useState(false);
  const [dialog, setDialog] = useState<DialogState | undefined>(() => {
    const resume = pendingOnLoad();
    return resume === undefined ? undefined : { resume };
  });
  const [dismissed, setDismissed] = useState<RoleChange | undefined>(undefined);
  const deactivate = useDeactivateRole();
  useExpiryRefetch(session);
  const change = useRoleChanges(session);

  useEffect(() => forgetPendingOnLoad(), []);

  useEffect(() => {
    if (!open) return;
    const closeOnClickOutside = (event: PointerEvent) => {
      if (event.target instanceof Node && rootRef.current?.contains(event.target) === false) {
        setOpen(false);
      }
    };
    const closeOnEscapeAfterFocusLeft = (event: globalThis.KeyboardEvent) => {
      if (event.key !== "Escape") return;
      setOpen(false);
      if (rootRef.current?.contains(document.activeElement) !== true) buttonRef.current?.focus();
    };
    document.addEventListener("pointerdown", closeOnClickOutside);
    document.addEventListener("keydown", closeOnEscapeAfterFocusLeft);
    return () => {
      document.removeEventListener("pointerdown", closeOnClickOutside);
      document.removeEventListener("keydown", closeOnEscapeAfterFocusLeft);
    };
  }, [open]);

  const shown = workingAs(session);
  /** AN-045: no business role active, one to switch on: say so instead of "no role". */
  const idle = needsActivation(session);
  const expiry = nextExpiry(session);
  const left = expiry === undefined ? undefined : timeLeft(expiry, now);
  const leftText = left === undefined ? undefined : t(left.key, left.params);
  const roleText = idle
    ? t("roles.switcher.activateToWork")
    : shown.role === undefined
      ? t("roles.switcher.noRole")
      : t(roleLabelKey(shown.role));
  const buttonRoles =
    shown.more > 0 ? `${roleText} ${t("roles.switcher.more", { count: shown.more })}` : roleText;
  const active = [...activeRoles(session)].sort(
    (a, b) => Date.parse(a.expiresAt) - Date.parse(b.expiresAt),
  );
  const available = activatable(session);
  const message = change === undefined ? undefined : changeMessage(change, list);
  const showNotice =
    change !== undefined && change !== dismissed && change.kind !== "added" && !open;

  const closeOnEscapeInside = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape" && open) {
      event.stopPropagation();
      setOpen(false);
      buttonRef.current?.focus();
    }
  };

  const openDialog = (role: RoleName) => {
    setOpen(false);
    deactivate.reset();
    setDialog({ role });
  };

  const deactivateError = deactivate.error;
  /**
   * The name stays "Working as" whatever the role: a role such as "Approver" in the name
   * would answer a page's search for its Approve button.
   */
  const accessibleName = t("roles.switcher.label");
  /** The deactivated role's row goes away: keep focus in the panel, on the switcher. */
  const focusSwitcherOnceRowIsGone = () => buttonRef.current?.focus();
  return (
    <div ref={rootRef} className={styles.switcher} onKeyDown={closeOnEscapeInside}>
      <button
        ref={buttonRef}
        type="button"
        className={`${bevelButton} ${styles.switcherButton}${idle ? ` ${styles.idle}` : ""}`}
        aria-expanded={open}
        aria-controls={panelId}
        aria-label={accessibleName}
        aria-describedby={`${id}-current`}
        onClick={() => setOpen((value) => !value)}
      >
        {idle ? (
          <span className={styles.roleName}>{roleText}</span>
        ) : (
          <>
            <span className={styles.workingAs}>{t("roles.switcher.workingAs")}</span>{" "}
            <span className={styles.roleName}>{roleText}</span>
          </>
        )}
        {shown.more > 0 && !idle ? (
          <span className={styles.more}> {t("roles.switcher.more", { count: shown.more })}</span>
        ) : null}
        {leftText === undefined ? null : (
          <span className={styles.left}>
            <span aria-hidden="true"> · </span>
            {leftText}
          </span>
        )}
        <svg className={styles.caret} viewBox="0 0 10 6" aria-hidden="true" focusable="false">
          <path d="M1 1l4 4 4-4" fill="none" stroke="currentColor" strokeWidth="1.5" />
        </svg>
      </button>
      <span id={`${id}-current`} className={visuallyHidden}>
        {leftText === undefined
          ? t("roles.switcher.current", { roles: buttonRoles })
          : t("roles.switcher.currentLeft", { roles: buttonRoles, left: leftText })}
      </span>
      <p role="status" className={visuallyHidden}>
        {message === undefined ? "" : t(message.key, message.params)}
      </p>
      {showNotice && message !== undefined ? (
        <div className={styles.dropNotice}>
          <span>{t(message.key, message.params)}</span>
          <button type="button" className={styles.linkButton} onClick={() => setDismissed(change)}>
            {t("roles.switcher.close")}
          </button>
        </div>
      ) : null}
      <div
        id={panelId}
        className={`${bevelRaised} ${styles.panel}`}
        role="group"
        aria-labelledby={titleId}
        hidden={!open}
      >
        <p id={titleId} className={styles.panelTitle}>
          {t("roles.switcher.title")}
        </p>
        {idle ? <p className={styles.warning}>{t("roles.switcher.noRoleIntro")}</p> : null}
        <p className={styles.muted}>{t("roles.switcher.intro")}</p>
        <p className={styles.groupTitle} id={`${id}-active`}>
          {t("roles.switcher.active")}
        </p>
        <ul className={styles.roleList} aria-labelledby={`${id}-active`}>
          {active.map((entry) => {
            const label = t(roleLabelKey(entry.role));
            const always = entry.source === "always";
            const entryLeft = timeLeft(Date.parse(entry.expiresAt), now);
            return (
              <li key={entry.role} className={styles.roleItem}>
                <span className={styles.roleLine}>
                  <span className={styles.roleName}>{label}</span>
                  <span className={styles.muted}>
                    {always
                      ? t("roles.switcher.always")
                      : `${t("roles.switcher.endsAt", {
                          time: time.format(new Date(entry.expiresAt)),
                        })} · ${t(entryLeft.key, entryLeft.params)}`}
                  </span>
                </span>
                {always ? null : (
                  <Button
                    size="small"
                    aria-label={t("roles.switcher.deactivateLabel", { role: label })}
                    disabled={deactivate.isPending}
                    onClick={() =>
                      deactivate.mutate(entry.role, { onSuccess: focusSwitcherOnceRowIsGone })
                    }
                  >
                    {t("roles.switcher.deactivate")}
                  </Button>
                )}
              </li>
            );
          })}
        </ul>
        {deactivateError !== null ? (
          <p className={styles.error} role="alert">
            {t(roleErrorKey(deactivateError), { role: "", conflicts: "", max: "" })}{" "}
            {deactivateError instanceof RoleChangeError &&
            deactivateError.isStepUp &&
            deactivateError.stepUpUrl !== undefined ? (
              <a href={stepUpHref(deactivateError.stepUpUrl, window.location.pathname)}>
                {t("roles.stepUp.action")}
              </a>
            ) : null}
          </p>
        ) : null}
        {available.length > 0 ? (
          <>
            <p className={styles.groupTitle} id={`${id}-available`}>
              {t("roles.switcher.available")}
            </p>
            <ul className={styles.roleList} aria-labelledby={`${id}-available`}>
              {available.map((role) => {
                const label = t(roleLabelKey(role));
                const blocking = conflictsInSession(session, role);
                const hintId = `${id}-${role}-hint`;
                const ofConflict = conflictRule(session, role) ?? "other";
                return (
                  <li key={role} className={styles.roleItem}>
                    <span className={styles.roleLine}>
                      <span className={styles.roleName}>{label}</span>
                      <span
                        id={hintId}
                        className={blocking.length > 0 ? styles.warning : styles.muted}
                      >
                        {blocking.length > 0
                          ? t(`roles.conflict.${ofConflict}`, {
                              role: label,
                              conflicts: list(blocking),
                            })
                          : rule(session, role)?.stepUpRequired === true
                            ? t("roles.switcher.stepUpHint")
                            : ""}
                      </span>
                    </span>
                    <Button
                      size="small"
                      aria-label={t("roles.switcher.activateLabel", { role: label })}
                      aria-describedby={hintId}
                      disabled={blocking.length > 0}
                      onClick={() => openDialog(role)}
                    >
                      {t("roles.switcher.activate")}
                    </Button>
                  </li>
                );
              })}
            </ul>
          </>
        ) : null}
        <p>
          <Link
            to={roleRoutePaths.activations}
            className={styles.panelLink}
            onClick={() => setOpen(false)}
          >
            {t("roles.switcher.myActivations")}
          </Link>
        </p>
      </div>
      {dialog !== undefined ? (
        <ActivationDialog
          session={session}
          initialRole={dialog.role}
          resume={dialog.resume}
          onClose={() => setDialog(undefined)}
          onActivated={() => {
            setDialog(undefined);
            buttonRef.current?.focus();
          }}
        />
      ) : null}
    </div>
  );
}

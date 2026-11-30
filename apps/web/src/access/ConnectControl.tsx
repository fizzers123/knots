import { useEffect, useRef, useState } from "react";

import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import { Button } from "../ui";
import { StepUpRequiredError } from "./api";
import styles from "./Access.module.css";
import { useAccessSessions, useConnect } from "./hooks";
import { SessionItem } from "./SessionItem";
import {
  connectSteps,
  liveSessionFor,
  targetLabel as labelOf,
  type AccessTarget,
  type ConnectPhase,
} from "./sessions";
import { StepList } from "./StepList";
import { StepUpPrompt } from "./StepUpPrompt";

export interface ConnectControlProps {
  ticketId: string;
  target: AccessTarget;
  /** Rail and drawers: countdown and controls without the detail list. */
  compact?: boolean;
  /**
   * Show the running session here (default). The ticket's AccessCard lists sessions
   * itself and passes false, so this control is only the Connect button and its flow.
   */
  showSession?: boolean;
}

/**
 * Connect to one target, justified by the ticket. Asks the API, which demands a recent
 * step-up; on `step_up_required` it shows the step-up prompt and stops there.
 *
 * It keeps showing a session after it ends (for example by ticket resolution). Resolving
 * the ticket ends its sessions, and the ticket no longer justifies a new one: then, as
 * while the AccessCard list shows the session, the control renders nothing. When the
 * Connect button gives way to the flow, keyboard focus stays in this control.
 */
export function ConnectControl({
  ticketId,
  target,
  compact = false,
  showSession = true,
}: ConnectControlProps) {
  const t = useT();
  const label = labelOf(target);
  const sessions = useAccessSessions(ticketId);
  const connectMutation = useConnect(ticketId);
  const [shownId, setShownId] = useState<string | undefined>(undefined);
  const root = useRef<HTMLDivElement>(null);
  const interacted = useRef(false);

  const live =
    sessions.data === undefined ? undefined : liveSessionFor(sessions.data, target.entityId);
  if (live !== undefined && live.id !== shownId) setShownId(live.id);
  const shown = live ?? sessions.data?.find((s) => s.id === shownId);
  const ticketResolved = sessions.data?.some((s) => s.endReason === "ticket_resolved") === true;

  useEffect(() => {
    const active = document.activeElement;
    if (interacted.current && (active === null || active === document.body)) {
      root.current?.focus();
    }
  });

  const startConnect = () => {
    interacted.current = true;
    setShownId(undefined);
    connectMutation.mutate({
      targetEntityId: target.entityId,
      ...(target.role === undefined ? {} : { role: target.role }),
    });
  };

  const error = connectMutation.error;
  const phase: ConnectPhase = connectMutation.isPending
    ? "checking"
    : error instanceof StepUpRequiredError
      ? "stepUp"
      : "idle";

  let body;
  if (phase !== "idle" || error !== null) {
    body = (
      <div className={styles.flow}>
        <StepList steps={connectSteps(phase, undefined)} ticketId={ticketId} targetLabel={label} />
        {error instanceof StepUpRequiredError ? (
          <StepUpPrompt
            stepUpUrl={error.stepUpUrl}
            purpose="connect"
            onCancel={() => connectMutation.reset()}
          />
        ) : error !== null ? (
          <div className={styles.actions}>
            <p role="alert" className={styles.error}>
              {t(connectErrorKey(error))}
            </p>
            <Button onClick={() => connectMutation.reset()}>{t("access.connect.cancel")}</Button>
          </div>
        ) : null}
      </div>
    );
  } else if (shown !== undefined && showSession) {
    const canReconnect = live === undefined && !ticketResolved;
    body = (
      <>
        <SessionItem session={shown} targetLabel={label} showSteps compact={compact} />
        {canReconnect && (
          <ConnectButton
            text={t("access.connect.again")}
            label={t("access.connect.again.label", { target: label })}
            onClick={startConnect}
          />
        )}
      </>
    );
  } else if (live === undefined && !ticketResolved) {
    body = (
      <ConnectButton
        text={t("access.connect.button")}
        label={t("access.connect.buttonTo", { target: label })}
        onClick={startConnect}
        disabled={sessions.isPending}
      />
    );
  } else {
    body = null;
  }

  return (
    <div ref={root} className={styles.connect} data-compact={compact} tabIndex={-1}>
      {body}
    </div>
  );
}

function connectErrorKey(error: Error): string {
  if (error instanceof ApiError && error.status === 409) return "access.connect.conflict";
  if (error instanceof ApiError && error.status === 403) return "access.connect.forbidden";
  return "access.connect.error";
}

function ConnectButton({
  text,
  label,
  onClick,
  disabled = false,
}: {
  text: string;
  label: string;
  onClick: () => void;
  disabled?: boolean;
}) {
  return (
    <Button
      variant="primary"
      className={styles.connectButton}
      aria-label={label}
      onClick={onClick}
      disabled={disabled}
    >
      {text}
    </Button>
  );
}

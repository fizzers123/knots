import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useId, useState } from "react";

import { useT } from "../i18n";
import { bevelRaised } from "../styles/classes";
import { Button, Chip, type ChipTone } from "../ui";
import { StepUpRequiredError } from "./api";
import styles from "./Access.module.css";
import { Countdown } from "./Countdown";
import { invalidateAccessSessions, useEnd, useExtend } from "./hooks";
import { connectSteps, extendChoices, type AccessSession } from "./sessions";
import { StepList } from "./StepList";
import { StepUpPrompt } from "./StepUpPrompt";
import { useFormatTime } from "./time";

/** The status chip's tone; the words always say the status. */
const STATUS_TONES: Partial<Record<AccessSession["status"], ChipTone>> = {
  active: "success",
  waiting_for_approval: "warning",
  activating: "warning",
  rejected: "danger",
};

export interface SessionItemProps {
  session: AccessSession;
  targetLabel: string;
  /** Show the step list also when the session is not in progress. */
  showSteps?: boolean;
  /** Countdown and controls only, for the rail and drawers. */
  compact?: boolean;
}

/** One access session: status, steps, countdown, details, recording, extend and end. */
export function SessionItem({ session, targetLabel, showSteps, compact }: SessionItemProps) {
  const t = useT();
  const formatTime = useFormatTime();
  const queryClient = useQueryClient();
  const ticketId = session.ticketId;
  const inProgress = session.status === "waiting_for_approval" || session.status === "activating";
  const refetch = useCallback(() => {
    void invalidateAccessSessions(queryClient, ticketId);
  }, [queryClient, ticketId]);

  const details: [string, string][] = [
    [t("access.session.account"), session.account],
    [t("access.session.role"), session.role],
    [t("access.session.method"), t(`access.method.${session.method}`)],
    [t("access.session.provider"), session.pamProvider],
  ];
  if (session.startedAt) details.push([t("access.session.started"), formatTime(session.startedAt)]);
  if (session.endedAt) details.push([t("access.session.ended"), formatTime(session.endedAt)]);
  if (session.endReason) {
    details.push([t("access.session.endReason"), t(`access.endReason.${session.endReason}`)]);
  }

  return (
    <article
      className={`${styles.session} ${bevelRaised}`}
      data-status={session.status}
      aria-label={t("access.session.label", { target: targetLabel })}
    >
      <div className={styles.sessionHeader}>
        <span className={styles.target}>{targetLabel}</span>
        <span className={styles.status} data-status={session.status} aria-live="polite">
          <Chip tone={STATUS_TONES[session.status] ?? "neutral"}>
            {t(`access.status.${session.status}`)}
          </Chip>
        </span>
      </div>
      {(showSteps === true || inProgress) && (
        <StepList
          steps={connectSteps("idle", session)}
          ticketId={ticketId}
          targetLabel={targetLabel}
          session={session}
        />
      )}
      {session.status === "active" && session.expiresAt && (
        <Countdown expiresAt={session.expiresAt} onExpire={refetch} />
      )}
      {compact !== true && (
        <dl className={styles.details}>
          {details.map(([term, value]) => (
            <div key={term} className={styles.detail}>
              <dt>{term}</dt>
              <dd>{value}</dd>
            </div>
          ))}
        </dl>
      )}
      <p className={styles.recording}>
        <span className={styles.muted}>{t("access.session.recording")}</span>{" "}
        {session.recordingRef ? (
          <code>{session.recordingRef}</code>
        ) : (
          <span>{t("access.session.noRecording")}</span>
        )}
      </p>
      {session.status === "active" && (
        <SessionControls session={session} targetLabel={targetLabel} />
      )}
    </article>
  );
}

function SessionControls({
  session,
  targetLabel,
}: {
  session: AccessSession;
  targetLabel: string;
}) {
  const t = useT();
  const selectId = useId();
  const extendMutation = useExtend(session.ticketId);
  const endMutation = useEnd(session.ticketId);
  const choices = extendChoices(session);
  const [picked, setPicked] = useState<number | undefined>(undefined);
  const minutes = picked !== undefined && choices.includes(picked) ? picked : choices[0];
  const busy = extendMutation.isPending || endMutation.isPending;
  const stepUp = [extendMutation.error, endMutation.error].find(
    (e): e is StepUpRequiredError => e instanceof StepUpRequiredError,
  );

  if (stepUp !== undefined) {
    return (
      <StepUpPrompt
        stepUpUrl={stepUp.stepUpUrl}
        purpose="extend"
        onCancel={() => {
          extendMutation.reset();
          endMutation.reset();
        }}
      />
    );
  }

  return (
    <div className={styles.controls}>
      {minutes === undefined ? (
        <p className={styles.muted}>{t("access.extend.max")}</p>
      ) : (
        <div className={styles.extend}>
          <label htmlFor={selectId}>{t("access.extend.label")}</label>
          <select
            id={selectId}
            value={minutes}
            onChange={(event) => setPicked(Number(event.target.value))}
            disabled={busy}
          >
            {choices.map((choice) => (
              <option key={choice} value={choice}>
                {t("access.extend.minutes", { minutes: choice })}
              </option>
            ))}
          </select>
          <Button
            disabled={busy}
            onClick={() => extendMutation.mutate({ sessionId: session.id, minutes })}
          >
            {t("access.extend.button")}
          </Button>
        </div>
      )}
      <Button
        className={styles.danger}
        disabled={busy}
        aria-label={t("access.end.label", { target: targetLabel })}
        onClick={() => endMutation.mutate(session.id)}
      >
        {t("access.end.button")}
      </Button>
      {extendMutation.isError && (
        <p role="alert" className={styles.error}>
          {t("access.extend.error")}
        </p>
      )}
      {endMutation.isError && (
        <p role="alert" className={styles.error}>
          {t("access.end.error")}
        </p>
      )}
    </div>
  );
}

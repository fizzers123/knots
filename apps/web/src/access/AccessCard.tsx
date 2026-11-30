import { useId } from "react";

import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import styles from "./Access.module.css";
import { ConnectControl } from "./ConnectControl";
import { useAccessSessions } from "./hooks";
import { SessionItem } from "./SessionItem";
import { entityKey, sortSessions, targetLabel, type AccessTarget } from "./sessions";

export interface AccessCardProps {
  ticketId: string;
  /** Targets the ticket justifies access to, each with its own Connect button. */
  targets?: readonly AccessTarget[];
  /** Heading level of the card title in the ticket page outline. */
  headingLevel?: 2 | 3;
}

/** The ticket's access card: Connect per target and every session with its recording. */
export function AccessCard({ ticketId, targets = [], headingLevel = 2 }: AccessCardProps) {
  const t = useT();
  const titleId = useId();
  const sessions = useAccessSessions(ticketId);
  const Heading = headingLevel === 2 ? "h2" : "h3";
  const SubHeading = headingLevel === 2 ? "h3" : "h4";
  const labelFor = (entityId: string) => {
    const target = targets.find((candidate) => candidate.entityId === entityId);
    return target === undefined ? entityKey(entityId) : targetLabel(target);
  };

  return (
    <section className={styles.card} aria-labelledby={titleId}>
      <Heading id={titleId} className={styles.cardTitle}>
        {t("access.card.title")}
      </Heading>
      <p className={styles.muted}>{t("access.card.intro")}</p>

      {targets.length > 0 && (
        <ul className={styles.targets} aria-label={t("access.card.connectTargets")}>
          {targets.map((target) => (
            <li key={target.entityId}>
              <ConnectControl ticketId={ticketId} target={target} showSession={false} />
            </li>
          ))}
        </ul>
      )}

      <SubHeading className={styles.subTitle}>{t("access.card.sessions")}</SubHeading>
      {sessions.isPending ? (
        <p className={styles.muted} role="status">
          {t("access.card.loading")}
        </p>
      ) : sessions.isError &&
        sessions.error instanceof ApiError &&
        (sessions.error.status === 403 || sessions.error.status === 404) ? (
        <p className={styles.muted}>{t("access.card.notForRole")}</p>
      ) : sessions.isError ? (
        <p className={styles.error} role="alert">
          {t("access.card.error")}
        </p>
      ) : sessions.data.length === 0 ? (
        <p className={styles.muted}>{t("access.card.empty")}</p>
      ) : (
        <ul className={styles.sessions}>
          {sortSessions(sessions.data).map((session) => (
            <li key={session.id}>
              <SessionItem session={session} targetLabel={labelFor(session.targetEntityId)} />
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

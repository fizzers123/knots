import { useQuery } from "@tanstack/react-query";

import { WorkItemLink } from "../entities";
import { useT } from "../i18n";
import { bevelRaised, bevelWell, titlebar, windowFace } from "../styles/classes";
import { WindowIcon } from "../ui";
import { TargetItem } from "./ActionRunner";
import styles from "./Actions.module.css";
import { actionCatalogQueryOptions, actionRunQueryOptions, type Approval } from "./queries";
import { RiskBadge } from "./RiskBadge";

/**
 * One of the caller's own pending approval steps: what waits for whom, read only.
 * Nobody decides their own request (NFR-05), so there is never a decision button here.
 * Drawn as a small window (ADR 0020 U1); a work item id opens the side peek (RD-011).
 */
export function OwnRequestItem({ approval }: { approval: Approval }) {
  const t = useT();
  const isRun = approval.subjectType === "action_run";
  const run = useQuery({ ...actionRunQueryOptions(approval.subjectId), enabled: isRun });
  const catalog = useQuery({ ...actionCatalogQueryOptions, enabled: isRun });
  const action = catalog.data?.find((a) => a.id === run.data?.actionId);
  const details = new Map((run.data?.targetDetails ?? []).map((d) => [d.entityId, d]));

  return (
    <li className={`${windowFace} ${bevelRaised} ${styles.card}`}>
      <div className={`${titlebar} ${styles.cardBar}`}>
        <WindowIcon kind="decide" className={styles.windowIcon} />
        <span className={styles.cardKind}>
          {t(`actions.approvals.subjectType.${approval.subjectType}`)}
        </span>
        <span className={styles.cardNote}>
          {t("actions.approvals.step", { step: approval.step })}
        </span>
      </div>
      <div className={`${bevelWell} ${styles.cardBody}`}>
        <div className={styles.cardHead}>
          <span className={styles.actionTitle}>
            {approval.subjectType === "ticket" ? (
              <WorkItemLink ticketId={approval.subjectId} className={styles.idLink} />
            ) : (
              (action?.title ?? approval.subjectId)
            )}
          </span>
          {action !== undefined ? <RiskBadge riskClass={action.riskClass} /> : null}
        </div>
        {isRun && run.data !== undefined ? (
          <dl className={styles.details}>
            <dt>{t("actions.approvals.run.ticket")}</dt>
            <dd>
              <WorkItemLink ticketId={run.data.ticketId} className={styles.idLink} />
            </dd>
            <dt>{t("actions.approvals.run.targets")}</dt>
            <dd>
              <ul className={styles.targets}>
                {(run.data.targets ?? []).map((target) => (
                  <TargetItem key={target} entityId={target} detail={details.get(target)} />
                ))}
              </ul>
            </dd>
          </dl>
        ) : null}
        <p className={styles.notice}>{t("actions.approvals.ownRequest")}</p>
      </div>
    </li>
  );
}

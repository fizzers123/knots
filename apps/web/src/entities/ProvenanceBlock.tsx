import { useQuery } from "@tanstack/react-query";
import { useId } from "react";

import { useLocale, useT } from "../i18n";
import { ApiError } from "../shell/api";
import { visuallyHidden } from "../styles/classes";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import styles from "./EntityPanel.module.css";
import { formatDate } from "./format";
import { Heading, subLevel, type HeadingLevel } from "./Heading";
import { EntityLink, WorkItemLink } from "./navigation";
import {
  assignmentGroupsQueryOptions,
  provenanceQueryOptions,
  type Approval,
  type Provenance,
} from "./queries";
import { SectionError } from "./SectionError";

/** Kinds whose existence is granted by a request (rules and permissions). */
export const PROVENANCE_KINDS: readonly string[] = ["firewall_rule", "group", "share"];

/**
 * Why a firewall rule, group or share exists: the request ticket that created it,
 * owners, reason and every approval with its comment (product section 1, Provenance).
 * The request opens in the side peek over the case (RD-011) with this entity on the
 * trail, so the peek and the request's page offer "Back to Rule #88"; from the entity
 * page, the request's page itself. A reason or next review the API masked for the reader
 * (its `maskedFields`, AN-109) shows the CID placeholder, never "not set".
 */
export function ProvenanceBlock({ entityId, level }: { entityId: string; level: HeadingLevel }) {
  const t = useT();
  const titleId = useId();
  const query = useQuery(provenanceQueryOptions(entityId));
  const missing = query.error instanceof ApiError && query.error.status === 404;

  return (
    <section className={styles.section} aria-labelledby={titleId}>
      <Heading level={level} id={titleId} className={styles.sectionTitle}>
        {t("entities.provenance.title")}
      </Heading>
      {query.isPending && <p className={styles.muted}>{t("common.loading")}</p>}
      {missing && <p className={styles.warning}>{t("entities.provenance.missing")}</p>}
      {query.isError && !missing && <SectionError onRetry={() => void query.refetch()} />}
      {query.data !== undefined && <ProvenanceDetails provenance={query.data} level={level} />}
    </section>
  );
}

function ProvenanceDetails({ provenance, level }: { provenance: Provenance; level: HeadingLevel }) {
  const t = useT();
  const locale = useLocale();
  const groups = useQuery(assignmentGroupsQueryOptions);
  const groupName = (id: string | null | undefined): string | undefined =>
    id === null || id === undefined
      ? undefined
      : (groups.data?.find((g) => g.id === id)?.name ?? id);
  const technicalOwner = groupName(provenance.technicalOwnerGroupId);
  const approvals = provenance.approvals ?? [];
  const notSet = <span className={styles.muted}>{t("entities.provenance.none")}</span>;

  return (
    <>
      {provenance.requestTicketId === null && (
        <p className={styles.warning}>{t("entities.provenance.orphan")}</p>
      )}
      <dl className={styles.fields}>
        <div className={styles.field}>
          <dt>{t("entities.provenance.request")}</dt>
          <dd>
            {provenance.requestTicketId === null ? (
              notSet
            ) : (
              <WorkItemLink ticketId={provenance.requestTicketId} className={styles.ticketLink} />
            )}
          </dd>
        </div>
        <div className={styles.field}>
          <dt>{t("entities.provenance.reason")}</dt>
          <dd>
            {isMasked(provenance, "reason") ? (
              <CidPlaceholder />
            ) : provenance.reason === "" ? (
              notSet
            ) : (
              provenance.reason
            )}
          </dd>
        </div>
        <div className={styles.field}>
          <dt>{t("entities.provenance.businessOwner")}</dt>
          <dd>
            {provenance.businessOwnerId === null ? (
              notSet
            ) : (
              <EntityLink entityId={`user:${provenance.businessOwnerId}`} />
            )}
          </dd>
        </div>
        <div className={styles.field}>
          <dt>{t("entities.provenance.technicalOwner")}</dt>
          <dd>{technicalOwner ?? notSet}</dd>
        </div>
        <div className={styles.field}>
          <dt>{t("entities.provenance.nextReview")}</dt>
          <dd>
            {isMasked(provenance, "nextReviewAt") ? (
              <CidPlaceholder />
            ) : provenance.nextReviewAt === null ? (
              notSet
            ) : (
              <time dateTime={provenance.nextReviewAt}>
                {formatDate(provenance.nextReviewAt, locale)}
              </time>
            )}
          </dd>
        </div>
      </dl>
      <Heading level={subLevel(level)} className={styles.subTitle}>
        {t("entities.provenance.approvals")}
      </Heading>
      {approvals.length === 0 ? (
        <p className={styles.muted}>{t("entities.provenance.noApprovals")}</p>
      ) : (
        <ol className={styles.approvals}>
          {approvals.map((approval) => (
            <ApprovalItem
              key={approval.id}
              approval={approval}
              approverGroup={groupName(approval.approverGroupId)}
            />
          ))}
        </ol>
      )}
    </>
  );
}

function ApprovalItem({
  approval,
  approverGroup,
}: {
  approval: Approval;
  approverGroup: string | undefined;
}) {
  const t = useT();
  const locale = useLocale();
  const noteId = useId();
  const decision = approval.decision ?? "pending";
  const hasNote = approval.note !== "";
  const approver =
    approval.approverId === null || approval.approverId === undefined ? undefined : (
      <EntityLink
        entityId={`user:${approval.approverId}`}
        {...(hasNote ? { "aria-describedby": noteId } : {})}
      />
    );

  return (
    <li className={styles.approval} data-decision={decision}>
      <p className={styles.approvalLine}>
        <span className={styles.badge}>
          {t("entities.provenance.step", { step: approval.step })}
        </span>{" "}
        <span>{t(`entities.provenance.decision.${decision}`)}</span>{" "}
        {approver ?? <span>{approverGroup}</span>}
        {approval.decidedAt !== null && approval.decidedAt !== undefined && (
          <>
            {" "}
            <time dateTime={approval.decidedAt}>
              {t("entities.provenance.decidedAt", { date: formatDate(approval.decidedAt, locale) })}
            </time>
          </>
        )}
      </p>
      {hasNote && (
        <figure className={styles.comment}>
          <figcaption className={visuallyHidden}>{t("entities.provenance.comment")}</figcaption>
          <blockquote id={noteId}>{approval.note}</blockquote>
        </figure>
      )}
    </li>
  );
}

import { useInfiniteQuery } from "@tanstack/react-query";
import type { TicketStatusFilter } from "@vibesoar/contracts-ts";
import { Link } from "@tanstack/react-router";
import { useId, useState } from "react";

import { useT } from "../i18n";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import { Button, PageHeader, Window } from "../ui";
import { myRequestsQueryOptions, type MyRequest } from "./api";
import { approvalSummary } from "./ApprovalProgress";
import { portalCrumbs } from "./crumbs";
import { errorMessage, translateError } from "./errors";
import { stateKey, typeKey, useFormatDateTime } from "./format";
import { PORTAL_PATHS } from "./paths";
import styles from "./Portal.module.css";

const STATUSES: readonly TicketStatusFilter[] = ["all", "open", "closed"];

/** The item's title, or the placeholder when its `maskedFields` names it (AN-083). */
export function RequestTitle({ item }: { item: MyRequest }) {
  return isMasked(item, "title") ? <CidPlaceholder /> : <>{item.title}</>;
}

/** The triage result and the reply that came with it (a masked reply: the placeholder). */
export function Outcome({ item }: { item: MyRequest }) {
  const t = useT();
  const masked = isMasked(item, "outcome");
  const hasText = masked || (item.outcome != null && item.outcome.trim() !== "");
  if (item.reportOutcome == null && !hasText) return null;
  return (
    <div className={styles.outcome}>
      {item.reportOutcome != null && (
        <p className={styles.outcomeLabel}>{t(`portal.reportOutcome.${item.reportOutcome}`)}</p>
      )}
      {masked ? (
        <CidPlaceholder block />
      ) : (
        hasText && (
          <p className={styles.freeText}>
            {t("portal.outcome.reply", { text: item.outcome ?? "" })}
          </p>
        )
      )}
    </div>
  );
}

function RequestCard({ item }: { item: MyRequest }) {
  const t = useT();
  const formatDateTime = useFormatDateTime();
  const approval = approvalSummary(t, item.approvalSteps);
  return (
    <li className={styles.card}>
      <h3 className={styles.cardTitle}>
        <Link to={PORTAL_PATHS.request} params={{ ticketId: item.ticketId }}>
          <RequestTitle item={item} />
        </Link>
      </h3>
      <dl className={styles.meta}>
        <div>
          <dt>{t("portal.requests.id")}</dt>
          <dd className={styles.ticketId}>{item.ticketId}</dd>
        </div>
        <div>
          <dt>{t("portal.requests.type")}</dt>
          <dd>{t(typeKey(item.type))}</dd>
        </div>
        <div>
          <dt>{t("portal.requests.state")}</dt>
          <dd>
            <span className={styles.state}>{t(stateKey(item.state))}</span>
          </dd>
        </div>
        <div>
          <dt>{t("portal.requests.submitted")}</dt>
          <dd>{formatDateTime(item.createdAt, "dateTime")}</dd>
        </div>
      </dl>
      {approval !== undefined && <p className={styles.approvalSummary}>{approval}</p>}
      <Outcome item={item} />
    </li>
  );
}

/**
 * "My requests": the work items the caller raised or that are for them, in the requester
 * view (`listMyRequests`): plain-language state and the outcome, nothing internal.
 */
export function MyRequestsPage() {
  const t = useT();
  const baseId = useId();
  const [status, setStatus] = useState<TicketStatusFilter>("all");
  const requests = useInfiniteQuery(myRequestsQueryOptions(status));
  const items = requests.data?.pages.flatMap((page) => page.items) ?? [];

  const filter = (
    <fieldset className={styles.filter}>
      <legend className={styles.filterLegend}>{t("portal.requests.filter")}</legend>
      <ul className={styles.inlineChoices}>
        {STATUSES.map((value) => {
          const id = `${baseId}-status-${value}`;
          return (
            <li key={value} className={styles.choice}>
              <input
                id={id}
                type="radio"
                name={`${baseId}-status`}
                checked={status === value}
                onChange={() => setStatus(value)}
              />
              <label htmlFor={id}>{t(`portal.requests.status.${value}`)}</label>
            </li>
          );
        })}
      </ul>
    </fieldset>
  );

  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={portalCrumbs(t, { label: t("portal.requests.title") })}
        title={t("portal.requests.title")}
        description={t("portal.requests.intro")}
      />
      <Window
        id="portal.requests.list"
        title={t("portal.requests.window")}
        icon="list"
        actions={filter}
        initiallyActive
      >
        {requests.isPending ? (
          <p role="status" className={styles.hint}>
            {t("common.loading")}
          </p>
        ) : requests.isError ? (
          <div role="alert" className={styles.errorBox}>
            <p>{translateError(t, errorMessage(requests.error))}</p>
            <Button onClick={() => void requests.refetch()}>{t("common.retry")}</Button>
          </div>
        ) : items.length === 0 ? (
          <p role="status">{t(`portal.requests.empty.${status}`)}</p>
        ) : (
          <>
            <p role="status" className={styles.hint}>
              {t("portal.requests.count", { count: items.length })}
            </p>
            <ul className={styles.cards}>
              {items.map((item) => (
                <RequestCard key={item.ticketId} item={item} />
              ))}
            </ul>
            {requests.hasNextPage && (
              <Button
                className={styles.more}
                disabled={requests.isFetchingNextPage}
                onClick={() => void requests.fetchNextPage()}
              >
                {requests.isFetchingNextPage ? t("common.loading") : t("portal.requests.more")}
              </Button>
            )}
          </>
        )}
      </Window>
    </div>
  );
}

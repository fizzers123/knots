import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { useT } from "../i18n";
import { PageHeader, Window } from "../ui";
import { ApprovalCard } from "./ApprovalCard";
import styles from "./Actions.module.css";
import { OwnRequestItem } from "./OwnRequestItem";
import { approvalInboxQueryOptions, meQueryOptions, pendingApprovalsQueryOptions } from "./queries";

/**
 * The Approvals inbox (NFR-05): one card per request the caller may decide now
 * (`listApprovalInbox`), with the context to decide and Approve / Reject inline. The
 * caller's own pending requests are listed apart, without any decision button; the
 * API enforces the same rules.
 *
 * Workstation layout (ADR 0020, RD-022): the page header "My work › Approvals", then the
 * window "Waiting for a decision" with one small window per request, and the window
 * "Your requests". A work item id opens the side peek (RD-011) over this page, so the
 * list stays mounted underneath and keeps its scroll position through Escape and Back.
 */
export function ApprovalsPage() {
  const t = useT();
  const inbox = useQuery(approvalInboxQueryOptions);
  const me = useQuery(meQueryOptions);
  const pending = useQuery(pendingApprovalsQueryOptions);
  const [announcement, setAnnouncement] = useState("");
  const myId = me.data?.user.id;

  const items = inbox.data?.items ?? [];
  const mine =
    myId === undefined ? [] : (pending.data?.items ?? []).filter((a) => a.requestedBy === myId);
  const title = t("actions.approvals.title");

  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[{ label: t("shell.nav.myWork") }, { label: title }]}
        title={title}
        description={t("actions.approvals.intro")}
      />
      <p role="status" className={styles.announcement}>
        {announcement}
      </p>
      {inbox.isPending || me.isPending ? (
        <p className={styles.muted}>{t("actions.approvals.loading")}</p>
      ) : inbox.isError ? (
        <p className={styles.error} role="alert">
          {t("actions.approvals.error")}{" "}
          <button type="button" className={styles.linkButton} onClick={() => void inbox.refetch()}>
            {t("common.retry")}
          </button>
        </p>
      ) : (
        <Window
          id="approvals.inbox"
          title={t("actions.approvals.forYou")}
          icon="decide"
          initiallyActive
        >
          <p className={styles.count}>
            {t("actions.approvals.forYouCount", { count: items.length })}
          </p>
          {items.length === 0 ? (
            <p className={styles.muted}>{t("actions.approvals.forYouEmpty")}</p>
          ) : (
            <ul className={styles.inbox}>
              {items.map((item) => (
                <li key={`${item.subjectType}:${item.subjectId}`}>
                  <ApprovalCard
                    item={item}
                    me={me.data}
                    headingLevel={3}
                    onDecided={setAnnouncement}
                    link="peek"
                  />
                </li>
              ))}
            </ul>
          )}
        </Window>
      )}
      {mine.length > 0 ? (
        <Window id="approvals.mine" title={t("actions.approvals.mine")} icon="history">
          <p className={styles.muted}>{t("actions.approvals.mineIntro")}</p>
          <ul className={styles.inbox}>
            {mine.map((approval) => (
              <OwnRequestItem key={approval.id} approval={approval} />
            ))}
          </ul>
        </Window>
      ) : null}
    </div>
  );
}

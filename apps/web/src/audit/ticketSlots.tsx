import { useInfiniteQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useT } from "../i18n";
import { Button, Window } from "../ui";
import type { TicketSlot, TicketSlotProps } from "../ticket/slots";
import { auditRecordsQueryOptions, SLOT_PAGE_SIZE } from "./api";
import styles from "./Audit.module.css";
import { AuditTable, errorText, useIsAuditor } from "./parts";
import { AUDIT_PATH } from "./paths";

/**
 * "Audit trail" on every work item, for auditors only (VS-032 slot `main.afterContext`,
 * after the activity feed): the records of `ticket:<id>`, newest first, with a link to
 * the full audit page filtered to it. Other roles render nothing and ask for nothing.
 * A Workstation window ("ticket.audit-trail", RD-023): the region "Audit trail".
 */
export function TicketAuditTrail({ ticketId }: { ticketId: string }) {
  const t = useT();
  const resource = `ticket:${ticketId}`;
  const records = useInfiniteQuery(auditRecordsQueryOptions({ resource }, SLOT_PAGE_SIZE));
  const items = records.data?.pages.flatMap((page) => page.items) ?? [];
  return (
    <Window
      id="ticket.audit-trail"
      title={t("audit.slot.title")}
      icon="history"
      note={t("audit.records.note")}
    >
      <div className={styles.section}>
        <p className={styles.muted}>{t("audit.slot.intro")}</p>
        {records.isPending ? (
          <p role="status" className={styles.muted}>
            {t("common.loading")}
          </p>
        ) : records.isError ? (
          <div role="alert" className={styles.alert}>
            <p>{errorText(records.error, t)}</p>
            <Button size="small" onClick={() => void records.refetch()}>
              {t("common.retry")}
            </Button>
          </div>
        ) : items.length === 0 ? (
          <p>{t("audit.slot.none")}</p>
        ) : (
          <AuditTable
            records={items}
            caption={t("audit.slot.caption", { ticketId })}
            showResource={false}
          />
        )}
        <div className={styles.actions}>
          {records.hasNextPage ? (
            <Button
              disabled={records.isFetchingNextPage}
              onClick={() => void records.fetchNextPage()}
            >
              {records.isFetchingNextPage ? t("common.loading") : t("audit.records.older")}
            </Button>
          ) : null}
          <Link to={AUDIT_PATH} search={{ resource }}>
            {t("audit.slot.open", { ticketId })}
          </Link>
        </div>
      </div>
    </Window>
  );
}

function AuditSlot({ ticket }: TicketSlotProps) {
  const auditor = useIsAuditor();
  return auditor === true ? <TicketAuditTrail ticketId={ticket.id} /> : null;
}

export const ticketSlots: TicketSlot[] = [
  { slot: "main.afterContext", id: "audit.trail", component: AuditSlot, order: 10 },
];

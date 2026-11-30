import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useMemo, type ReactNode } from "react";

import { meQueryOptions } from "../home/queries";
import { useLocale, useT } from "../i18n";
import { ApiError } from "../shell/api";
import { routePaths } from "../shell/paths";
import { mono, visuallyHidden } from "../styles/classes";
import { Button, Chip, DataTable, type ChipTone } from "../ui";
import { auditPeopleQueryOptions, verifyQueryOptions, type AuditRecord } from "./api";
import styles from "./Audit.module.css";
import { detailRows, formatAuditTime, ticketOfResource } from "./format";

/** Only `auditor` reads the audit log (`vibesoar_api.audit.routes`); the API decides. */
export function isAuditor(roles: readonly string[] | undefined): boolean {
  return roles?.includes("auditor") ?? false;
}

/** Whether the caller is an auditor; `undefined` while the session loads. */
export function useIsAuditor(): boolean | undefined {
  const me = useQuery(meQueryOptions);
  if (me.data === undefined) return me.isError ? false : undefined;
  return isAuditor(me.data.user.roles);
}

/** Display names by user ID; unknown IDs (and a failed directory) show the ID. */
export function useActorName(): (actorId: string | null | undefined) => string {
  const t = useT();
  const people = useQuery(auditPeopleQueryOptions);
  const names = useMemo(
    () => new Map((people.data?.items ?? []).map((person) => [person.id, person.displayName])),
    [people.data],
  );
  return (actorId) => {
    if (actorId == null) return t("audit.actor.system");
    const name = names.get(actorId);
    return name === undefined ? actorId : t("audit.actor.named", { name, id: actorId });
  };
}

export function errorText(error: unknown, t: (key: string) => string): string {
  if (error instanceof ApiError) {
    if (error.status === 403) return t("audit.error.forbidden");
    if (error.kind === "invalid_response") return t("audit.error.invalid");
  }
  return t("audit.error.failed");
}

function Details({ record }: { record: AuditRecord }) {
  const t = useT();
  const rows = detailRows(record.details);
  if (rows.length === 0 && record.sourceIp == null) {
    return <span className={styles.muted}>{t("audit.details.none")}</span>;
  }
  return (
    <dl className={styles.details}>
      {record.sourceIp != null ? (
        <div className={styles.detailRow}>
          <dt>{t("audit.details.sourceIp")}</dt>
          <dd className={styles.mono}>{record.sourceIp}</dd>
        </div>
      ) : null}
      {rows.map((row) => (
        <div key={row.key} className={styles.detailRow}>
          <dt>{row.key}</dt>
          <dd className={row.masked ? styles.masked : undefined}>
            {row.masked ? (
              <>
                {row.value} <span className={visuallyHidden}>{t("audit.details.masked")}</span>
              </>
            ) : (
              row.value
            )}
          </dd>
        </div>
      ))}
    </dl>
  );
}

function Resource({ resource }: { resource: string }) {
  const ticketId = ticketOfResource(resource);
  if (ticketId === undefined) return <span className={styles.mono}>{resource}</span>;
  return (
    <Link to={routePaths.ticket} params={{ ticketId }} className={styles.mono}>
      {resource}
    </Link>
  );
}

const OUTCOME_TONE: Record<AuditRecord["outcome"], ChipTone> = {
  success: "success",
  denied: "warning",
  failure: "danger",
};

/**
 * The audit trail's pieces: the records table, the chain status badge and the access
 * check. API text is rendered as text, never as HTML (NFR-11).
 *
 * The records, newest first: seq, Zurich time, actor, action, (resource,) outcome,
 * details. A kit `DataTable`: it scrolls sideways instead of cutting the last column off,
 * and below 40 rem each record becomes a card. The column order is what the e2e reads.
 */
export function AuditTable({
  records,
  caption,
  showResource,
}: {
  records: readonly AuditRecord[];
  caption: string;
  showResource: boolean;
}) {
  const t = useT();
  const locale = useLocale();
  const actorName = useActorName();
  const head = {
    seq: t("audit.column.seq"),
    time: t("audit.column.time"),
    actor: t("audit.column.actor"),
    action: t("audit.column.action"),
    resource: t("audit.column.resource"),
    outcome: t("audit.column.outcome"),
    details: t("audit.column.details"),
  };
  return (
    <DataTable label={caption} stack>
      <thead>
        <tr>
          <th scope="col" data-align="end">
            {head.seq}
          </th>
          <th scope="col">{head.time}</th>
          <th scope="col">{head.actor}</th>
          <th scope="col">{head.action}</th>
          {showResource ? <th scope="col">{head.resource}</th> : null}
          <th scope="col">{head.outcome}</th>
          <th scope="col">{head.details}</th>
        </tr>
      </thead>
      <tbody>
        {records.map((record) => (
          <tr key={record.seq}>
            <td data-label={head.seq} data-align="end">
              {record.seq}
            </td>
            <td data-label={head.time} className={`${mono} ${styles.time}`}>
              <time dateTime={record.at}>{formatAuditTime(record.at, locale)}</time>
            </td>
            <td data-label={head.actor}>{actorName(record.actorId)}</td>
            <td data-label={head.action} className={styles.mono}>
              {record.action}
            </td>
            {showResource ? (
              <td data-label={head.resource}>
                <Resource resource={record.resource} />
              </td>
            ) : null}
            <td data-label={head.outcome}>
              <Chip tone={OUTCOME_TONE[record.outcome]}>
                {t(`audit.outcome.${record.outcome}`)}
              </Chip>
            </td>
            <td data-label={head.details} className={styles.detailsCell}>
              <Details record={record} />
            </td>
          </tr>
        ))}
      </tbody>
    </DataTable>
  );
}

/**
 * "Intact" or "Broken at record #n", from `GET /audit/verify`, with "Check again". It sits
 * in the "Hash chain" window, whose title names it ("Hash chain Intact" as the e2e reads).
 */
export function ChainStatus() {
  const t = useT();
  const locale = useLocale();
  const verify = useQuery(verifyQueryOptions);
  const number = new Intl.NumberFormat(locale);
  let status: ReactNode;
  if (verify.isPending) {
    status = (
      <span role="status">
        <Chip>{t("audit.chain.checking")}</Chip>
      </span>
    );
  } else if (verify.isError) {
    status = <span role="alert">{errorText(verify.error, t)}</span>;
  } else if (verify.data.ok) {
    status = (
      <>
        <Chip tone="success">{t("audit.chain.ok")}</Chip>
        <span>
          {t("audit.chain.okDetail", {
            checked: number.format(verify.data.checked),
            head: String(verify.data.headSeq),
          })}
        </span>
      </>
    );
  } else {
    const broken = verify.data.broken;
    status = (
      <>
        <Chip tone="danger">{t("audit.chain.broken")}</Chip>
        <span>
          {broken == null
            ? t("audit.chain.brokenUnknown")
            : t("audit.chain.brokenAt", {
                seq: String(broken.seq),
                reason: t(`audit.chain.reason.${broken.reason}`),
              })}
        </span>
      </>
    );
  }
  return (
    <div className={styles.chain} aria-live="polite">
      {status}
      <Button size="small" disabled={verify.isFetching} onClick={() => void verify.refetch()}>
        {t("audit.chain.again")}
      </Button>
    </div>
  );
}

import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";

import { useT } from "../i18n";
import { routePaths } from "../shell/paths";
import { isMasked } from "../ticket/masked";
import { DataTable, PageHeader, Window } from "../ui";
import styles from "./Compliance.module.css";
import {
  Countdown,
  DateTime,
  DeadlineKindLabel,
  Disclaimer,
  LoadError,
  Loading,
  MetAt,
} from "./parts";
import { NotRequired } from "./notRequired";
import { deadlinesQueryOptions, regimesQueryOptions, ruleName, type DeadlineItem } from "./queries";
import { useNow } from "./time";

/** Open clocks first, then the ones that need no notice (AN-059), each the next due first. */
function byDueAt(a: DeadlineItem, b: DeadlineItem): number {
  const settled = Number(a.notRequired != null) - Number(b.notRequired != null);
  return (
    settled || Date.parse(a.dueAt) - Date.parse(b.dueAt) || a.ticketId.localeCompare(b.ticketId)
  );
}

/**
 * Reporting deadlines across all tickets, earliest first, with a live countdown: the
 * "Reporting clocks" window under a page header (RD-023, ADR 0020 U1 and U3).
 */
export function DeadlinesPage() {
  const t = useT();
  const now = useNow();
  const deadlines = useQuery(deadlinesQueryOptions);
  const regimes = useQuery(regimesQueryOptions);
  const regimeById = new Map((regimes.data ?? []).map((regime) => [regime.id, regime]));
  const rows = [...(deadlines.data ?? [])].sort(byDueAt);
  const title = t("compliance.deadlines.title");
  const head = {
    ticket: t("compliance.deadlines.ticket"),
    regime: t("compliance.deadlines.regime"),
    report: t("compliance.deadlines.report"),
    due: t("compliance.deadlines.due"),
    remaining: t("compliance.deadlines.remaining"),
  };
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[{ label: t("shell.nav.compliance") }, { label: title }]}
        title={title}
        description={<p>{t("compliance.deadlines.intro")}</p>}
      >
        <Disclaimer detail />
      </PageHeader>
      <Window
        id="compliance.reporting-clocks"
        title={t("compliance.deadlines.window")}
        icon="clock"
        note={t("compliance.deadlines.windowNote")}
        initiallyActive
      >
        {deadlines.isPending ? <Loading /> : null}
        {deadlines.isError ? <LoadError onRetry={() => void deadlines.refetch()} /> : null}
        {deadlines.data?.length === 0 ? <p>{t("compliance.deadlines.empty")}</p> : null}
        {rows.length > 0 ? (
          <DataTable label={t("compliance.deadlines.caption")} stack>
            <thead>
              <tr>
                <th scope="col">{head.ticket}</th>
                <th scope="col">{head.regime}</th>
                <th scope="col">{head.report}</th>
                <th scope="col">{head.due}</th>
                <th scope="col" data-align="end">
                  {head.remaining}
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => {
                const regime = regimeById.get(row.regimeId);
                return (
                  <tr key={`${row.ticketId}/${row.regimeId}/${row.ruleId}`}>
                    <th scope="row" className={`${styles.mono} ${styles.id}`}>
                      <Link to={routePaths.ticket} params={{ ticketId: row.ticketId }}>
                        {row.ticketId}
                      </Link>
                    </th>
                    <td data-label={head.regime}>{regime?.name ?? row.regimeId}</td>
                    <td data-label={head.report}>
                      {ruleName(regime, row.ruleId)} <DeadlineKindLabel kind={row.kind} />
                    </td>
                    <td data-label={head.due}>
                      <DateTime iso={row.dueAt} />
                    </td>
                    <td data-label={head.remaining} data-align="end">
                      {row.notRequired != null ? (
                        <NotRequired
                          dispensation={row.notRequired}
                          timeMasked={isMasked(row, "notRequired.decidedAt")}
                        />
                      ) : row.metAt != null ? (
                        <MetAt iso={row.metAt} />
                      ) : (
                        <Countdown dueAt={row.dueAt} now={now} />
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </DataTable>
        ) : null}
      </Window>
    </div>
  );
}

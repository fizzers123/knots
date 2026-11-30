import { useQuery } from "@tanstack/react-query";

import { useLocale, useT } from "../i18n";
import { Chip } from "../ui";
import styles from "./Actions.module.css";
import { formatDateTime } from "./format";
import { Heading, type HeadingLevel } from "./Heading";
import { actionRunsQueryOptions, type ActionDefinition, type ActionRun } from "./queries";
import { StatusBadge } from "./RiskBadge";

/** A run the worker is still on: the list asks again soon, so "Succeeded" shows by itself. */
const IN_FLIGHT: ReadonlySet<ActionRun["status"]> = new Set(["pending", "queued", "running"]);
export const IN_FLIGHT_POLL_MS = 2000;
/** A run waiting for someone else's decision: asked again now and then (FT-094). */
export const WAITING_POLL_MS = 15_000;

/**
 * How soon the runs are asked for again: while a run is in flight every 2 s, while one
 * waits for its approval every 15 s, otherwise never (the list is final).
 */
export function runsRefetchInterval(runs: readonly ActionRun[] | undefined): number | false {
  if (runs === undefined) return false;
  if (runs.some((run) => IN_FLIGHT.has(run.status))) return IN_FLIGHT_POLL_MS;
  if (runs.some((run) => run.status === "waiting_for_approval")) return WAITING_POLL_MS;
  return false;
}

interface RunListProps {
  ticketId: string;
  actions: readonly ActionDefinition[];
  headingLevel: HeadingLevel;
  /**
   * Only the list, without its own section and heading: for a window titled "Recent
   * runs" that already names the region.
   */
  bare?: boolean;
}

export function RunList({ ticketId, actions, headingLevel, bare = false }: RunListProps) {
  const t = useT();
  const locale = useLocale();
  const runs = useQuery({
    ...actionRunsQueryOptions(ticketId),
    refetchInterval: (query) => runsRefetchInterval(query.state.data),
  });

  const title = (actionId: string) => actions.find((a) => a.id === actionId)?.title ?? actionId;
  const headingId = `action-runs-${ticketId}`;

  const sorted = [...(runs.data ?? [])].sort((a, b) => b.createdAt.localeCompare(a.createdAt));

  const body = runs.isPending ? (
    <p className={styles.muted}>{t("actions.runs.loading")}</p>
  ) : runs.isError ? (
    <p className={styles.error} role="alert">
      {t("actions.runs.error")}{" "}
      <button type="button" className={styles.linkButton} onClick={() => void runs.refetch()}>
        {t("common.retry")}
      </button>
    </p>
  ) : sorted.length === 0 ? (
    <p className={styles.muted}>{t("actions.runs.empty")}</p>
  ) : (
    <ul className={styles.runList}>
      {sorted.map((run) => (
        <li key={run.id} className={styles.runItem}>
          <div className={styles.runHead}>
            <span className={styles.actionTitle}>{title(run.actionId)}</span>
            <StatusBadge status={run.status} />
            {run.dryRun ? (
              <Chip shape="box" dashed>
                {t("actions.runs.dryRun")}
              </Chip>
            ) : null}
          </div>
          <p className={styles.muted}>
            <time dateTime={run.createdAt}>{formatDateTime(run.createdAt, locale)}</time>
            {" · "}
            {t("actions.runs.requestedBy", { user: run.requestedBy })}
            {run.approvedBy === null || run.approvedBy === undefined
              ? null
              : `, ${t("actions.runs.approvedBy", { user: run.approvedBy })}`}
            {" · "}
            {t("actions.runs.targets", { count: run.targets?.length ?? 0 })}
          </p>
          {run.status === "waiting_for_approval" ? (
            <p className={styles.muted}>{t("actions.runs.waiting")}</p>
          ) : null}
        </li>
      ))}
    </ul>
  );

  if (bare) return <div className={styles.runs}>{body}</div>;
  return (
    <section className={styles.runs} aria-labelledby={headingId}>
      <Heading level={headingLevel} id={headingId} className={styles.subTitle}>
        {t("actions.runs.title")}
      </Heading>
      {body}
    </section>
  );
}

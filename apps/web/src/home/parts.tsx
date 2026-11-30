import { Link } from "@tanstack/react-router";
import { useId, type ReactNode } from "react";

import { useT } from "../i18n";
import { queueViewSearch } from "../queues/search";
import { ApiError } from "../shell/api";
import type { Queue } from "../shell/queries";
import type { SlaStatus } from "@vibesoar/contracts-ts";
import styles from "./Home.module.css";

export interface QueryView {
  isPending: boolean;
  isError: boolean;
  error: unknown;
  refetch: () => unknown;
}

/** The list view behind an SLA link: the given SLA states, the next deadline first. */
export function slaView(sla: SlaStatus[] = []) {
  return queueViewSearch({ sla, sort: "slaDueAt", order: "asc" });
}

/** The caller's own team queues (`groupIds` of `GET /me`), by name. */
export function myTeamQueues(queues: readonly Queue[], groupIds: readonly string[]): Queue[] {
  const mine = new Set(groupIds);
  return queues
    .filter((queue) => queue.kind === "group" && mine.has(queue.groupId ?? queue.id))
    .sort((a, b) => a.name.localeCompare(b.name));
}

/** Loading and error text of one window. A missing route (404) is "not available yet". */
export function LoadState({ query }: { query: QueryView }) {
  const t = useT();
  if (query.isPending) {
    return (
      <p className={styles.muted} role="status">
        {t("common.loading")}
      </p>
    );
  }
  if (!query.isError) return null;
  const missing = query.error instanceof ApiError && query.error.status === 404;
  return (
    <p className={styles.muted}>
      {t(missing ? "home.card.unavailable" : "home.card.error")}{" "}
      {!missing && (
        <button type="button" className={styles.linkButton} onClick={() => void query.refetch()}>
          {t("common.retry")}
        </button>
      )}
    </p>
  );
}

export interface TileLink {
  label: string;
  to: string;
  params?: Readonly<Record<string, string>>;
  search?: Partial<Record<string, string>>;
}

/**
 * One tile of "Needs you now": what it is, the number, one line of detail and where to act.
 * The links are described by the label and the number, so "Show breached" says of what.
 */
export function Tile({
  label,
  value,
  detail,
  links,
  hot = false,
}: {
  label: string;
  value: number | undefined;
  detail?: ReactNode;
  links: readonly TileLink[];
  hot?: boolean;
}) {
  const t = useT();
  const id = useId();
  return (
    <li className={styles.tile} data-hot={hot && (value ?? 0) > 0 ? "true" : undefined}>
      <span id={`${id}-label`} className={styles.tileLabel}>
        {label}
      </span>
      <span id={`${id}-value`} className={styles.tileValue}>
        {value === undefined ? t("home.stat.unknown") : t("home.stat.value", { count: value })}
      </span>
      {detail === undefined ? null : <span className={styles.tileDetail}>{detail}</span>}
      {links.map((link) => (
        <Link
          key={`${link.to}/${link.label}`}
          to={link.to}
          {...(link.params === undefined ? {} : { params: link.params })}
          {...(link.search === undefined ? {} : { search: link.search })}
          className={styles.tileLink}
          aria-describedby={`${id}-label ${id}-value`}
        >
          {link.label}
        </Link>
      ))}
    </li>
  );
}

/** A count tile of My queue: "4 Open work items assigned to me", linked to the list. */
export function Stat({
  count,
  label,
  to,
  params,
  search,
  tone,
}: {
  count: number | undefined;
  label: string;
  to: string;
  params?: Readonly<Record<string, string>>;
  search?: Partial<Record<string, string>>;
  tone?: "warning" | "danger";
}) {
  const t = useT();
  return (
    <li>
      <Link
        to={to}
        {...(params === undefined ? {} : { params })}
        {...(search === undefined ? {} : { search })}
        className={styles.stat}
        data-tone={tone !== undefined && (count ?? 0) > 0 ? tone : undefined}
      >
        <span className={styles.statValue}>
          {count === undefined ? t("home.stat.unknown") : t("home.stat.value", { count })}
        </span>{" "}
        <span className={styles.statLabel}>{label}</span>
      </Link>
    </li>
  );
}

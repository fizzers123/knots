import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";

import {
  deadlinesQueryOptions,
  NotRequired,
  regimesQueryOptions,
  type Dispensation,
} from "../compliance";
import { useT } from "../i18n";
import { useNow } from "../queues/SlaBadge";
import { useDateTimeFormat } from "../shell/format";
import { routePaths } from "../shell/paths";
import { useDisplayName } from "../shell/people";
import { mono } from "../styles/classes";
import { isMasked } from "../ticket/masked";
import { SlaClock, Window } from "../ui";
import { HOME_WINDOW } from "./cards";
import styles from "./Home.module.css";
import { LoadState } from "./parts";
import { latestHandoverQueryOptions, type ShiftHandover } from "./queries";
import { useRecentlyOpened, type RecentItem } from "./recent";

/** The reporting clocks shown on Home; the full list is on the Reporting deadlines page. */
export const CLOCKS_LIMIT = 4;

type Deadline = {
  ticketId: string;
  regimeId: string;
  ruleId: string;
  dueAt: string;
  metAt?: string | null | undefined;
  notRequired?: Dispensation | null | undefined;
};

/**
 * Open deadlines first, the next due first; then the ones that need no notice (AN-059),
 * the next due first; then the ones met, the latest first.
 */
export function clockOrder(a: Deadline, b: Deadline): number {
  const settled = Number(a.notRequired != null) - Number(b.notRequired != null);
  if (settled !== 0 && a.metAt == null && b.metAt == null) return settled;
  const aMet = a.metAt ?? null;
  const bMet = b.metAt ?? null;
  if (aMet === null && bMet !== null) return -1;
  if (aMet !== null && bMet === null) return 1;
  if (aMet !== null && bMet !== null) return Date.parse(bMet) - Date.parse(aMet);
  return Date.parse(a.dueAt) - Date.parse(b.dueAt) || a.ticketId.localeCompare(b.ticketId);
}

/**
 * The side windows of Home (RD-012): Reporting clocks, Latest handover and Recently opened.
 * They are the only windows a person may hide (ADR 0020 U2); "Show hidden windows" in the
 * page's header brings them back. A hidden window renders nothing and asks for nothing.
 */
export interface SideWindowProps {
  /** Called after the window was hidden (moves focus to "Show hidden windows"). */
  onHide: () => void;
}

export function ReportingClocks({ onHide }: SideWindowProps) {
  const t = useT();
  const now = useNow();
  const deadlines = useQuery(deadlinesQueryOptions);
  const regimes = useQuery(regimesQueryOptions);
  const regimeById = new Map((regimes.data ?? []).map((regime) => [regime.id, regime]));
  const rows = [...(deadlines.data ?? [])].sort(clockOrder).slice(0, CLOCKS_LIMIT);
  return (
    <Window
      id={HOME_WINDOW.clocks}
      title={t("home.clocks.title")}
      icon="clock"
      hideable
      onHide={onHide}
    >
      <LoadState query={deadlines} />
      {deadlines.data !== undefined && rows.length === 0 ? (
        <p className={styles.muted}>{t("home.clocks.none")}</p>
      ) : null}
      {rows.length > 0 ? (
        <ul className={styles.clocks} aria-label={t("home.clocks.label")}>
          {rows.map((row) => {
            const regime = regimeById.get(row.regimeId);
            const rule = regime?.deadlines.find((entry) => entry.id === row.ruleId);
            return (
              <li key={`${row.ticketId}/${row.regimeId}/${row.ruleId}`} className={styles.clock}>
                <span>
                  {t("home.clocks.rule", {
                    authority: regime?.authority ?? row.regimeId,
                    rule: rule?.name ?? row.ruleId,
                  })}
                </span>
                {row.notRequired != null ? (
                  <NotRequired
                    dispensation={row.notRequired}
                    timeMasked={isMasked(row, "notRequired.decidedAt")}
                  />
                ) : (
                  <SlaClock dueAt={row.dueAt} metAt={row.metAt ?? null} now={now} />
                )}
                <Link
                  to={routePaths.ticket}
                  params={{ ticketId: row.ticketId }}
                  className={`${mono} ${styles.small}`}
                >
                  {row.ticketId}
                </Link>
              </li>
            );
          })}
        </ul>
      ) : null}
      <p className={styles.more}>
        <Link to={routePaths.complianceReporting}>{t("home.clocks.link")}</Link>
      </p>
    </Window>
  );
}

function HandoverSummary({ handover }: { handover: ShiftHandover }) {
  const t = useT();
  const format = useDateTimeFormat();
  const name = useDisplayName();
  const acknowledged = handover.acknowledgedBy ?? null;
  return (
    <>
      <p>
        {t("home.handover.summary", {
          team: handover.team,
          start: format.format(new Date(handover.shiftStart)),
          end: format.format(new Date(handover.shiftEnd)),
          author: name(handover.author),
        })}
      </p>
      <p className={styles.muted}>
        {t("home.handover.openItems", { count: handover.openItems?.length ?? 0 })}
      </p>
      <p className={acknowledged === null ? styles.attention : styles.muted}>
        {acknowledged === null
          ? t("home.handover.notAcknowledged")
          : t("home.handover.acknowledged", { person: name(acknowledged) })}
      </p>
    </>
  );
}

export function LatestHandover({ onHide }: SideWindowProps) {
  const t = useT();
  const query = useQuery(latestHandoverQueryOptions);
  const latest = query.data?.items[0];
  return (
    <Window
      id={HOME_WINDOW.handover}
      title={t("home.handover.title")}
      icon="handover"
      hideable
      onHide={onHide}
    >
      <div className={styles.stack}>
        <LoadState query={query} />
        {query.data !== undefined &&
          (latest === undefined ? (
            <p className={styles.muted}>{t("home.handover.none")}</p>
          ) : (
            <HandoverSummary handover={latest} />
          ))}
        <p className={styles.more}>
          <Link to={routePaths.shiftHandovers}>{t("home.handover.link")}</Link>
        </p>
      </div>
    </Window>
  );
}

function RecentLink({ item }: { item: RecentItem }) {
  const t = useT();
  if (item.kind === "ticket") {
    return (
      <Link to={routePaths.ticket} params={{ ticketId: item.id }} className={mono}>
        {item.id}
      </Link>
    );
  }
  if (item.kind === "rule") {
    return (
      <Link to={routePaths.rule} params={{ ruleNumber: item.id }}>
        {t("home.recent.rule", { number: item.id })}
      </Link>
    );
  }
  return (
    <Link to={routePaths.entity} params={{ entityId: item.id }} className={mono}>
      {item.id}
    </Link>
  );
}

export function RecentlyOpened({ onHide }: SideWindowProps) {
  const t = useT();
  const items = useRecentlyOpened();
  return (
    <Window
      id={HOME_WINDOW.recent}
      title={t("home.recent.title")}
      icon="history"
      hideable
      onHide={onHide}
    >
      {items.length === 0 ? (
        <p className={styles.muted}>{t("home.recent.none")}</p>
      ) : (
        <ul className={styles.recent} aria-label={t("home.recent.label")}>
          {items.map((item) => (
            <li key={`${item.kind}:${item.id}`}>
              <RecentLink item={item} />
            </li>
          ))}
        </ul>
      )}
    </Window>
  );
}

import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef } from "react";

import { useLocale, useT } from "../i18n";
import { DISPLAY_TIME_ZONE } from "../shell/format";
import { queuesQueryOptions } from "../shell/queries";
import { Button, useHiddenWindows } from "../ui";
import { homeCards, SIDE_WINDOWS, HOME_WINDOW } from "./cards";
import styles from "./Home.module.css";
import { readsQueues } from "./menu";
import { MyQueue } from "./MyQueue";
import { NeedsYouNow } from "./NeedsYouNow";
import { Canaries, FlowsWaiting, MyRequests, PortalStart, Sources } from "./OtherWindows";
import { myTeamQueues } from "./parts";
import { meQueryOptions } from "./queries";
import { useRecordOpened } from "./recent";
import { LatestHandover, RecentlyOpened, ReportingClocks } from "./SideWindows";

export { homeCards } from "./cards";

/** "morning" before noon, "afternoon" before six, else "evening", in the bank's zone. */
export function partOfDay(now: Date): "morning" | "afternoon" | "evening" {
  const hour = Number(
    new Intl.DateTimeFormat("en", {
      hour: "numeric",
      hourCycle: "h23",
      timeZone: DISPLAY_TIME_ZONE,
    }).format(now),
  );
  if (hour < 12) return "morning";
  return hour < 18 ? "afternoon" : "evening";
}

function Greeting({ name, teams }: { name: string; teams: readonly string[] }) {
  const t = useT();
  const locale = useLocale();
  const now = new Date();
  const date = new Intl.DateTimeFormat(locale, {
    weekday: "long",
    day: "numeric",
    month: "long",
    year: "numeric",
    timeZone: DISPLAY_TIME_ZONE,
  }).format(now);
  return (
    <div>
      <p className={styles.greeting}>{t(`home.greeting.${partOfDay(now)}`, { name })}</p>
      <p className={styles.sub}>
        {teams.length === 0
          ? date
          : t("home.greeting.withTeams", { date, teams: teams.join(", ") })}
      </p>
    </div>
  );
}

/** Records "Recently opened" while Home is shown to someone who opens work items. */
function RecordOpened() {
  useRecordOpened();
  return null;
}

/**
 * The home page per role (KN-021, RD-012), shown at "/" under the overview heading, as
 * Workstation windows (ADR 0020 U1, U2):
 *
 * - "Needs you now": what waits for the caller's decision, the SLA state of their teams and
 *   the latest handover, one tile each;
 * - "My queue": the SLA tiles of their own work items, quick views of their queues and the
 *   next work items by SLA deadline;
 * - the side windows Reporting clocks, Latest handover and Recently opened, the only ones a
 *   person may hide ("Show hidden windows" brings them back);
 * - the portal start and My requests for staff without a business role, and Flows waiting,
 *   PROD canaries and Sources for the people who run the pipeline.
 *
 * Each window appears only for roles the policy lets read its data (./cards.ts), loads on
 * its own, and degrades on its own: a route that fails or is not deployed yet leaves the
 * rest of the page intact.
 */
export function HomeDashboard() {
  const t = useT();
  const me = useQuery(meQueryOptions);
  const roles = me.data?.user.roles ?? [];
  const queues = useQuery({ ...queuesQueryOptions, enabled: readsQueues(roles) });
  const cards = homeCards(roles);
  const side = useMemo(
    () =>
      SIDE_WINDOWS.filter(
        (id) =>
          (id === HOME_WINDOW.clocks && cards.reportingClocks) ||
          (id === HOME_WINDOW.handover && cards.handover) ||
          (id === HOME_WINDOW.recent && cards.recentlyOpened),
      ),
    [cards.reportingClocks, cards.handover, cards.recentlyOpened],
  );
  const { hidden, showAll } = useHiddenWindows(side);
  const showHiddenRef = useRef<HTMLButtonElement>(null);
  /** After hiding a window, focus moves to "Show hidden windows" (it exists from then on). */
  const focusPending = useRef(false);
  const onHide = useCallback(() => {
    focusPending.current = true;
  }, []);
  useEffect(() => {
    if (!focusPending.current || hidden.length === 0) return;
    focusPending.current = false;
    showHiddenRef.current?.focus();
  }, [hidden.length]);

  if (me.data === undefined) return null;
  const groupIds = me.data.user.groupIds ?? [];
  const teams = myTeamQueues(queues.data ?? [], groupIds);
  const workTeams = cards.teamSla ? teams : [];
  const any = Object.values(cards).some(Boolean);
  const shown = side.filter((id) => !hidden.includes(id));
  const main = cards.work || cards.portalStart || cards.sources;
  return (
    <div className={styles.home}>
      <div className={styles.header}>
        <Greeting name={me.data.user.displayName} teams={teams.map((team) => team.name)} />
        {hidden.length > 0 ? (
          <p className={styles.restore}>
            <span>{t("home.hidden.count", { count: hidden.length })}</span>
            <Button ref={showHiddenRef} size="small" onClick={showAll}>
              {t("home.showHidden")}
            </Button>
          </p>
        ) : null}
      </div>
      {!any && <p className={styles.muted}>{t("home.empty")}</p>}
      {cards.recentlyOpened ? <RecordOpened /> : null}
      <NeedsYouNow
        approvals={cards.approvals}
        routedApprovals={cards.routedApprovals}
        teams={workTeams}
        handover={cards.handover}
      />
      {main || shown.length > 0 ? (
        <div className={shown.length > 0 ? `${styles.grid} ${styles.withSide}` : styles.grid}>
          {main ? (
            <div className={styles.column}>
              {cards.portalStart && <PortalStart />}
              {cards.requests && <MyRequests />}
              {cards.work && <MyQueue teams={workTeams} />}
              {cards.sources && <FlowsWaiting />}
              {cards.sources && <Canaries roles={roles} />}
              {cards.sources && <Sources />}
            </div>
          ) : null}
          {shown.length > 0 ? (
            <div className={styles.column}>
              {cards.reportingClocks && <ReportingClocks onHide={onHide} />}
              {cards.handover && <LatestHandover onHide={onHide} />}
              {cards.recentlyOpened && <RecentlyOpened onHide={onHide} />}
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

import { useQuery } from "@tanstack/react-query";

import { useT } from "../i18n";
import { useDateTimeFormat } from "../shell/format";
import { routePaths } from "../shell/paths";
import { useDisplayName } from "../shell/people";
import { approvalInboxQueryOptions, inboxCount, type Queue } from "../shell/queries";
import { isMasked } from "../ticket/masked";
import { Window } from "../ui";
import { HOME_WINDOW } from "./cards";
import styles from "./Home.module.css";
import { LoadState, slaView, Tile, type TileLink } from "./parts";
import { latestHandoverQueryOptions } from "./queries";

export interface NeedsYouNowProps {
  /** Approver roles: the decision tile is always shown. */
  approvals: boolean;
  /** Staff with `ticket.decide`: the decision tile only while a step waits for them. */
  routedApprovals: boolean;
  /** The caller's own team queues, for the SLA tiles (empty: no SLA tiles). */
  teams: readonly Queue[];
  /** The latest shift handover tile. */
  handover: boolean;
}

function DecisionTile() {
  const t = useT();
  const name = useDisplayName();
  const inbox = useQuery(approvalInboxQueryOptions);
  const count = inbox.data === undefined ? undefined : inboxCount(inbox.data);
  const first = inbox.data?.items[0];
  /** A masked title is never quoted: the id stands in (maskedFields, AN-083). */
  const quotedTitle = (item: NonNullable<typeof first>) =>
    isMasked(item, "title") ? item.ticketId : (item.title ?? item.ticketId);
  const detail =
    first === undefined
      ? count === 0
        ? t("home.needs.decision.none")
        : undefined
      : t("home.needs.decision.first", {
          title: quotedTitle(first),
          person: first.requesterName ?? name(first.requestedBy),
        });
  return (
    <Tile
      label={t("home.needs.decision", { count: count ?? 1 })}
      value={count}
      detail={inbox.isError ? <LoadState query={inbox} /> : detail}
      links={[{ label: t("home.needs.decision.link"), to: routePaths.approvals }]}
      hot
    />
  );
}

function SlaTile({ kind, teams }: { kind: "breached" | "atRisk"; teams: readonly Queue[] }) {
  const t = useT();
  const countOf = (team: Queue) =>
    kind === "breached" ? (team.slaCounts?.breached ?? 0) : (team.slaCounts?.atRisk ?? 0);
  const status = kind === "breached" ? "breached" : "at_risk";
  const single = teams.length === 1 ? teams[0] : undefined;
  const total = teams.reduce((sum, team) => sum + countOf(team), 0);
  const label = t(`home.needs.${kind}.label`, {
    team: single?.name ?? t("home.needs.teams", { count: teams.length }),
  });
  const link = (team: Queue): TileLink => ({
    label:
      single === undefined
        ? t(`home.needs.${kind}.linkTeam`, { team: team.name })
        : t(`home.needs.${kind}.link`),
    to: routePaths.queue,
    params: { queueId: team.id },
    search: slaView([status]),
  });
  const counted = teams.filter((team) => countOf(team) > 0);
  /** Several teams: the ones with a count, by name; all names when none has one. */
  const detail =
    single !== undefined
      ? t("home.needs.teamOpen", { count: single.count })
      : counted.length > 0
        ? counted
            .map((team) => t("home.needs.perTeam", { team: team.name, count: countOf(team) }))
            .join(" · ")
        : teams.map((team) => team.name).join(", ");
  const links = single === undefined ? counted.map(link) : [link(single)];
  return (
    <Tile label={label} value={total} detail={detail} links={links} hot={kind === "breached"} />
  );
}

function HandoverTile() {
  const t = useT();
  const name = useDisplayName();
  const time = useDateTimeFormat("time");
  const query = useQuery(latestHandoverQueryOptions);
  const latest = query.data?.items[0];
  const link = { label: t("home.needs.handover.link"), to: routePaths.shiftHandovers };
  if (latest === undefined) {
    return (
      <Tile
        label={t("home.handover.title")}
        value={query.data === undefined ? undefined : 0}
        detail={
          query.data === undefined ? <LoadState query={query} /> : t("home.needs.handover.none")
        }
        links={[link]}
      />
    );
  }
  const open = latest.openItems?.length ?? 0;
  const acknowledgedAt = latest.acknowledgedAt ?? null;
  return (
    <Tile
      label={t("home.needs.handover.label", { person: name(latest.author) })}
      value={open}
      detail={
        acknowledgedAt === null
          ? t("home.needs.handover.notAcknowledged", { count: open })
          : t("home.needs.handover.acknowledged", {
              count: open,
              time: time.format(new Date(acknowledgedAt)),
            })
      }
      links={[link]}
    />
  );
}

/** The decision tile for staff: only once the inbox says a step waits for them. */
function useRoutedDecisionWaits(enabled: boolean): boolean {
  const inbox = useQuery({ ...approvalInboxQueryOptions, enabled });
  return enabled && inbox.data !== undefined && inboxCount(inbox.data) > 0;
}

/**
 * "Needs you now" (RD-012): one tile per thing that waits for the caller, each with its
 * number and where to act. Never hideable (ADR 0020 U2): hiding work is not an option.
 *
 * - Your decision: the approvals inbox (`listApprovalInbox`), for approver roles always and
 *   for staff with a routed step only while one waits (as the menu's Approvals entry).
 * - SLA breached and SLA at risk: `Queue.slaCounts` of the caller's own team queues.
 * - Handover from …: the latest shift handover (`listShiftHandovers`, limit 1).
 */
export function NeedsYouNow({ approvals, routedApprovals, teams, handover }: NeedsYouNowProps) {
  const t = useT();
  const routedWaits = useRoutedDecisionWaits(!approvals && routedApprovals);
  const decision = approvals || routedWaits;
  if (!decision && teams.length === 0 && !handover) return null;
  return (
    <Window id={HOME_WINDOW.needs} title={t("home.needs.title")} icon="alert">
      <ul className={styles.tiles}>
        {decision ? <DecisionTile /> : null}
        {teams.length > 0 ? <SlaTile kind="breached" teams={teams} /> : null}
        {teams.length > 0 ? <SlaTile kind="atRisk" teams={teams} /> : null}
        {handover ? <HandoverTile /> : null}
      </ul>
    </Window>
  );
}

import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useMemo, useState } from "react";

import { useT } from "../i18n";
import { classificationLabel, priorityLabel, stateLabel } from "../queues/labels";
import { queueViewSearch } from "../queues/search";
import { routePaths } from "../shell/paths";
import { useDisplayName } from "../shell/people";
import { queuesQueryOptions, type Queue } from "../shell/queries";
import { mono } from "../styles/classes";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import {
  Button,
  buttonClassName,
  Chip,
  Classification,
  CLASSIFICATIONS,
  DataTable,
  Severity,
  SEVERITIES,
  SlaClock,
  Window,
  type ClassificationLevel,
  type SeverityLevel,
} from "../ui";
import { HOME_WINDOW } from "./cards";
import styles from "./Home.module.css";
import { LoadState, slaView, Stat } from "./parts";
import {
  ASSIGNED_QUEUE_ID,
  assignedTicketsQueryOptions,
  HOME_TOP_LIMIT,
  teamTicketsQueryOptions,
  type QueueTicket,
} from "./queries";
import { homeCounts, shownClock } from "./stats";
import { useNow } from "../queues/SlaBadge";

const isSeverity = (value: string): value is SeverityLevel =>
  (SEVERITIES as readonly string[]).includes(value);
const isClassification = (value: string): value is ClassificationLevel =>
  (CLASSIFICATIONS as readonly string[]).includes(value);

function TicketTable({
  label,
  tickets,
  now,
}: {
  label: string;
  tickets: readonly QueueTicket[];
  now: number;
}) {
  const t = useT();
  const name = useDisplayName();
  return (
    <DataTable label={label} stack>
      <thead>
        <tr>
          <th scope="col">{t("home.work.col.id")}</th>
          <th scope="col">{t("home.work.col.title")}</th>
          <th scope="col">{t("home.work.col.state")}</th>
          <th scope="col">{t("home.work.col.severity")}</th>
          <th scope="col">{t("home.work.col.assignee")}</th>
          <th scope="col">{t("home.work.col.sla")}</th>
          <th scope="col">{t("home.work.col.class")}</th>
        </tr>
      </thead>
      <tbody>
        {tickets.map((ticket) => {
          const clock = shownClock(ticket);
          const assignee = ticket.assigneeId ?? null;
          const priority = ticket.priority ?? null;
          const classification = ticket.classification ?? null;
          return (
            <tr key={ticket.id}>
              <td data-label={t("home.work.col.id")}>
                <Link
                  to={routePaths.ticket}
                  params={{ ticketId: ticket.id }}
                  className={`${mono} ${styles.idLink}`}
                >
                  {ticket.id}
                </Link>
              </td>
              <td data-label={t("home.work.col.title")}>
                {isMasked(ticket, "title") ? <CidPlaceholder /> : ticket.title}
              </td>
              <td data-label={t("home.work.col.state")}>
                <Chip>{stateLabel(t, ticket.state)}</Chip>
              </td>
              <td data-label={t("home.work.col.severity")}>
                {isMasked(ticket, "priority") ? (
                  <CidPlaceholder />
                ) : priority === null ? null : isSeverity(priority) ? (
                  <Severity level={priority} />
                ) : (
                  priorityLabel(t, priority)
                )}
              </td>
              <td data-label={t("home.work.col.assignee")} className={styles.nowrap}>
                {isMasked(ticket, "assigneeId") ? (
                  <CidPlaceholder />
                ) : assignee === null ? (
                  t("home.work.unassigned")
                ) : (
                  name(assignee)
                )}
              </td>
              <td data-label={t("home.work.col.sla")}>
                {isMasked(ticket, "sla") ? (
                  <CidPlaceholder />
                ) : (
                  <SlaClock
                    dueAt={clock?.dueAt ?? null}
                    metAt={clock?.metAt ?? null}
                    breached={clock?.breached ?? null}
                    now={now}
                  />
                )}
              </td>
              <td data-label={t("home.work.col.class")}>
                {classification === null ? null : isClassification(classification) ? (
                  <Classification value={classification} />
                ) : (
                  classificationLabel(t, classification)
                )}
              </td>
            </tr>
          );
        })}
      </tbody>
    </DataTable>
  );
}

/** The next work items of one of the caller's team queues. */
function TeamList({ team, now }: { team: Queue; now: number }) {
  const t = useT();
  const query = useQuery(teamTicketsQueryOptions(team.id));
  const items = query.data?.items.slice(0, HOME_TOP_LIMIT) ?? [];
  return (
    <>
      <LoadState query={query} />
      {query.data !== undefined &&
        (items.length === 0 ? (
          <p className={styles.muted}>{t("home.work.noneTeam")}</p>
        ) : (
          <TicketTable
            label={t("home.work.nextIn", { queue: team.name })}
            tickets={items}
            now={now}
          />
        ))}
    </>
  );
}

/**
 * "My queue" (RD-012): the SLA tiles of the caller's own work items (open, due today, SLA
 * at risk), quick views of "Assigned to me" and the caller's own team queues, and the next
 * work items of the chosen view by SLA deadline. Every list is one the sidebar already
 * offers the caller; each number and view links to the queue page filtered to match.
 */
export function MyQueue({ teams }: { teams: readonly Queue[] }) {
  const t = useT();
  const now = useNow();
  const queues = useQuery(queuesQueryOptions);
  const assigned = useQuery(assignedTicketsQueryOptions);
  const [view, setView] = useState<string>(ASSIGNED_QUEUE_ID);
  const counts = useMemo(
    () => (assigned.data === undefined ? undefined : homeCounts(assigned.data.items, new Date())),
    [assigned.data],
  );
  const mine = queues.data?.find((queue) => queue.kind === "assigned_to_me");
  const mineId = mine?.id ?? ASSIGNED_QUEUE_ID;
  const team = teams.find((queue) => queue.id === view);
  const shownId = team?.id ?? mineId;
  const shownName = team?.name ?? t("home.work.assigned");
  const top = assigned.data?.items.slice(0, HOME_TOP_LIMIT) ?? [];
  return (
    <Window
      id={HOME_WINDOW.queue}
      title={t("home.work.title")}
      icon="list"
      note={t("home.work.note")}
      initiallyActive
    >
      <div className={styles.queue}>
        <ul className={styles.stats} aria-label={t("home.work.tiles")}>
          <Stat
            count={mine?.count}
            label={t("home.work.open")}
            to={routePaths.queue}
            params={{ queueId: mineId }}
            search={slaView()}
          />
          <Stat
            count={counts?.dueToday}
            label={t("home.work.dueToday")}
            to={routePaths.queue}
            params={{ queueId: mineId }}
            search={queueViewSearch({ sort: "dueAt", order: "asc" })}
            tone="warning"
          />
          <Stat
            count={counts?.slaAtRisk}
            label={t("home.work.slaAtRisk")}
            to={routePaths.queue}
            params={{ queueId: mineId }}
            search={slaView(["breached", "at_risk"])}
            tone="danger"
          />
        </ul>
        <div className={styles.views}>
          {teams.length > 0 ? (
            <div role="group" aria-label={t("home.work.quickViews")} className={styles.viewGroup}>
              <Button
                size="small"
                pressed={team === undefined}
                onClick={() => setView(ASSIGNED_QUEUE_ID)}
              >
                {t("home.work.quickView", {
                  name: t("home.work.assigned"),
                  count: mine?.count ?? "–",
                })}
              </Button>
              {teams.map((queue) => (
                <Button
                  key={queue.id}
                  size="small"
                  pressed={queue.id === team?.id}
                  onClick={() => setView(queue.id)}
                >
                  {t("home.work.quickView", { name: queue.name, count: queue.count })}
                </Button>
              ))}
            </div>
          ) : null}
          <span className={styles.viewsLabel}>{t("home.work.views")}</span>
          <Link
            to={routePaths.queue}
            params={{ queueId: shownId }}
            search={queueViewSearch({
              priority: ["critical", "high"],
              sort: "slaDueAt",
              order: "asc",
            })}
            className={buttonClassName("default", "small")}
          >
            {t("home.work.viewHigh")}
          </Link>
          <Link
            to={routePaths.queue}
            params={{ queueId: shownId }}
            search={slaView(["breached"])}
            className={buttonClassName("default", "small")}
          >
            {t("home.work.viewBreached")}
          </Link>
        </div>
        {team === undefined ? (
          <>
            <LoadState query={queues.isError ? queues : assigned} />
            {assigned.data !== undefined &&
              (top.length === 0 ? (
                <p className={styles.muted}>{t("home.work.none")}</p>
              ) : (
                <TicketTable label={t("home.work.next")} tickets={top} now={now} />
              ))}
          </>
        ) : (
          <TeamList key={team.id} team={team} now={now} />
        )}
        <p className={styles.more}>
          <Link to={routePaths.queue} params={{ queueId: shownId }} search={slaView()}>
            {team === undefined ? t("home.work.all") : t("home.work.allTeam", { queue: shownName })}
          </Link>
        </p>
      </div>
    </Window>
  );
}

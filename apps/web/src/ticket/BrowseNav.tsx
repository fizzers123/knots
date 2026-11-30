import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { useMemo } from "react";

import { useT, type Translate } from "../i18n";
import { browsePosition } from "../shell/browse";
import { routePaths } from "../shell/paths";
import { queuesQueryOptions, type Queue } from "../shell/queries";
import { useShortcuts, type Shortcut } from "../shell/shortcuts";
import { Breadcrumbs, Browse, type Crumb } from "../ui";
import styles from "./TicketPage.module.css";
import type { AssignmentGroup, Ticket } from "./types";

/**
 * The topic heading of the sidebar (`shell.topic.<topic>`, RD-003). Undefined when the
 * catalog has no such heading, so an unknown topic never shows a raw key. A strict
 * translator (tests) throws on a missing key: no heading then either.
 */
export function topicLabel(t: Translate, topic: string | null | undefined): string | undefined {
  if (topic === null || topic === undefined) return undefined;
  const key = `shell.topic.${topic}`;
  try {
    const text = t(key);
    return text === key ? undefined : text;
  } catch {
    return undefined;
  }
}

/**
 * The trail to the work item: the team's topic (a heading without a page), the team
 * (a link to its queue only when the person's own queues list it, `GET /queues`), the id.
 */
export function ticketCrumbs(
  t: Translate,
  ticket: Pick<Ticket, "id" | "assignmentGroupId">,
  group: Pick<AssignmentGroup, "id" | "name" | "topic"> | undefined,
  queues: readonly Queue[] | undefined,
): Crumb[] {
  const groupId = ticket.assignmentGroupId ?? undefined;
  const queue =
    groupId === undefined
      ? undefined
      : queues?.find((q) => q.kind === "group" && (q.groupId ?? q.id) === groupId);
  const crumbs: Crumb[] = [];
  const topic = topicLabel(t, group?.topic ?? queue?.topic);
  if (topic !== undefined) crumbs.push({ label: topic });
  const team = group?.name ?? queue?.name ?? groupId;
  if (team !== undefined) {
    crumbs.push(
      queue === undefined ? { label: team } : { label: team, href: `/queues/${queue.id}` },
    );
  }
  crumbs.push({ label: ticket.id, mono: true });
  return crumbs;
}

/**
 * The line above the work item (ADR 0020 U3): the breadcrumb that follows the sidebar
 * ("Detection and response › SOC L2 › SEC-INC-48213") and, when the work item was opened
 * from a work item list (shell/browse.ts), "← <list>", "3 of 24", Previous and Next.
 * `[` and `]` do the same as Previous and Next; they only open another work item, they
 * never change one.
 */
export function BrowseNav({
  ticket,
  group,
}: {
  ticket: Ticket;
  group: AssignmentGroup | undefined;
}) {
  const t = useT();
  const navigate = useNavigate();
  const queues = useQuery(queuesQueryOptions);
  const ticketId = ticket.id;
  const browse = useMemo(() => browsePosition(ticketId), [ticketId]);

  const shortcuts = useMemo<Shortcut[]>(() => {
    if (browse === undefined) return [];
    const open = (id: string | undefined) => () => {
      if (id !== undefined) void navigate({ to: routePaths.ticket, params: { ticketId: id } });
    };
    return [
      {
        id: "ticket-previous",
        keys: ["["],
        labelKey: "ticket.browse.previous",
        group: "ticket",
        run: open(browse.previous),
      },
      {
        id: "ticket-next",
        keys: ["]"],
        labelKey: "ticket.browse.next",
        group: "ticket",
        run: open(browse.next),
      },
    ];
  }, [browse, navigate]);
  useShortcuts(shortcuts);

  return (
    <div className={styles.pageTop}>
      <Breadcrumbs items={ticketCrumbs(t, ticket, group, queues.data)} />
      <Browse
        position={browse}
        hrefFor={(id) => `/tickets/${encodeURIComponent(id)}`}
        keyShortcuts={{ previous: "[", next: "]" }}
      />
    </div>
  );
}

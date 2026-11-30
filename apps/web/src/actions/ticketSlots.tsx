import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";

import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import type { TicketSlot, TicketSlotProps } from "../ticket/slots";
import { presetParams, suggestActions } from "../ticket/suggestions";
import { Window } from "../ui";
import { ActionPanel, type SuggestedAction } from "./ActionPanel";
import { ApprovalCard } from "./ApprovalCard";
import styles from "./Actions.module.css";
import {
  actionCatalogQueryOptions,
  actionRunsQueryOptions,
  approvalInboxQueryOptions,
  meQueryOptions,
} from "./queries";
import { RunList } from "./RunList";

/**
 * The caller's decision on this work item, when the inbox lists one (NFR-05). After the
 * decision the request leaves the inbox; the outcome stays announced.
 */
export function TicketDecision({ ticket }: TicketSlotProps) {
  const t = useT();
  const titleId = useId();
  const inbox = useQuery(approvalInboxQueryOptions);
  const me = useQuery(meQueryOptions);
  const [announcement, setAnnouncement] = useState("");
  const items = (inbox.data?.items ?? []).filter((item) => item.ticketId === ticket.id);
  if (items.length === 0) {
    return announcement === "" ? null : (
      <p role="status" className={styles.announcement}>
        {announcement}
      </p>
    );
  }
  return (
    <section className={styles.ticketDecision} aria-labelledby={titleId}>
      <h3 id={titleId} className={styles.subTitle}>
        {t("actions.ticketDecision.title")}
      </h3>
      <p role="status" className={styles.announcement}>
        {announcement}
      </p>
      {items.map((item) => (
        <ApprovalCard
          key={`${item.subjectType}:${item.subjectId}`}
          item={item}
          me={me.data}
          headingLevel={4}
          onDecided={setAnnouncement}
        />
      ))}
    </section>
  );
}

/**
 * Suggested actions from the context, then the whole catalog. While the context loads (or
 * after it failed) nothing is suggested, but the whole catalog stays available.
 */
export function NextSteps({ ticket, sections }: TicketSlotProps) {
  const t = useT();
  const contextLoadingOrFailed = sections === undefined;
  const found = contextLoadingOrFailed ? undefined : suggestActions(sections);
  const presets = presetParams(found ?? []);
  const suggestions: SuggestedAction[] | undefined = found?.map((suggestion) => ({
    actionId: suggestion.actionId,
    reason: t(`actions.suggestion.reason.${suggestion.reason}`),
    targetCount: suggestion.targets.length,
    ...(presets[suggestion.actionId] === undefined ? {} : { preset: presets[suggestion.actionId] }),
  }));
  return (
    <ActionPanel
      ticketId={ticket.id}
      presetParams={presets}
      headingLevel={3}
      showRuns={false}
      {...(suggestions === undefined ? {} : { suggestions })}
    />
  );
}

/**
 * The work item's recent runs as a rail window; nothing while there are none, and nothing
 * without permission to read runs (403/404), as the rail does.
 */
export function RecentRuns({ ticket }: TicketSlotProps) {
  const t = useT();
  const runs = useQuery(actionRunsQueryOptions(ticket.id));
  const catalog = useQuery(actionCatalogQueryOptions);
  if (runs.data !== undefined && runs.data.length === 0) return null;
  const mayNotReadRuns = runs.error instanceof ApiError && [403, 404].includes(runs.error.status);
  if (mayNotReadRuns) return null;
  return (
    <Window id="ticket.recent-runs" title={t("actions.runs.title")} icon="history">
      <RunList ticketId={ticket.id} actions={catalog.data ?? []} headingLevel={2} bare />
    </Window>
  );
}

/**
 * The actions feature on the ticket page (VS-032 slots):
 * - `rail.suggestedActions` (replaces the default): the caller's pending decision on this
 *   work item, if the approvals inbox lists one, then the suggested actions as buttons
 *   with reason and risk, and "All actions…". Every button opens the runner in a sheet.
 * - `rail.recentRuns`: the work item's recent action runs, when there are any.
 */
export const ticketSlots: TicketSlot[] = [
  { slot: "rail.suggestedActions", id: "actions.decision", component: TicketDecision, order: -10 },
  {
    slot: "rail.suggestedActions",
    id: "actions.nextSteps",
    component: NextSteps,
    replacesDefault: true,
  },
  { slot: "rail.recentRuns", id: "actions.recentRuns", component: RecentRuns },
];

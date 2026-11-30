import { useQuery } from "@tanstack/react-query";
import { useId, useState, type ReactNode } from "react";

import { AccessCard, useAccessSessions, type AccessTarget } from "../access";
import { ActionPanel } from "../actions";
import {
  obligationsQueryOptions,
  regimesQueryOptions,
  ReportingCard,
  reportingSummary,
  useNow,
} from "../compliance";
import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import { Window, type WindowIconKind } from "../ui";
import { Badge, CidPlaceholder, label, TicketLink } from "./format";
import { isMasked } from "./masked";
import { MaskedOr } from "./MaskedOr";
import { rec, records, str } from "./json";
import { usePeople } from "./people";
import { actionsQueryOptions, childTicketsQueryOptions } from "./queries";
import { Slot, type SlotName } from "./slots";
import { presetParams, withCatalog, type Suggestion } from "./suggestions";
import styles from "./TicketPage.module.css";
import type { AssignmentGroup, ContextSection, Ticket } from "./types";
import { isCase } from "./workflow";

/** Devices of the ticket's context that Connect may open a session to (JIT, NFR-03). */
export function accessTargets(sections: readonly ContextSection[] | undefined): AccessTarget[] {
  const targets = new Map<string, AccessTarget>();
  const data = (kind: ContextSection["kind"]) => rec(sections?.find((s) => s.kind === kind)?.data);
  for (const device of records(data("endpoint").devices)) {
    const id = str(device.deviceId);
    const dns = str(rec(device.machine).computerDnsName);
    if (id !== undefined) {
      targets.set(
        id,
        dns === undefined
          ? { entityId: id }
          : { entityId: id, label: (dns.split(".")[0] ?? dns).toUpperCase() },
      );
    }
  }
  for (const host of records(data("network").nac)) {
    const id = str(host.deviceId);
    const name = str(rec(host.host).hostName);
    if (id !== undefined && !targets.has(id)) {
      targets.set(id, name === undefined ? { entityId: id } : { entityId: id, label: name });
    }
  }
  return [...targets.values()];
}

function isForbidden(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 403 || error.status === 404);
}

interface CardProps {
  /** The anchor (`#ticket-rail-reporting`, the header chip's target); focusable from code. */
  id: string;
  /** The window id, remembered collapsed state (`ticket.next-steps`). */
  windowId: string;
  title: string;
  icon: WindowIconKind;
  note?: string;
  slot?: SlotName;
  ticket: Ticket;
  sections: readonly ContextSection[] | undefined;
  children: ReactNode;
}

/** One rail card as a window (ADR 0020 U1): collapse and open, never hidden (U2). */
function RailCard({
  id,
  windowId,
  title,
  icon,
  note,
  slot,
  ticket,
  sections,
  children,
}: CardProps) {
  const t = useT();
  return (
    <div className={styles.railCard} id={id} tabIndex={-1}>
      <Window id={windowId} title={title} icon={icon} {...(note === undefined ? {} : { note })}>
        {slot === undefined ? (
          children
        ) : (
          <Slot
            name={slot}
            ticket={ticket}
            sections={sections}
            failed={<p className={styles.muted}>{t("ticket.slot.failed")}</p>}
          >
            {children}
          </Slot>
        )}
      </Window>
    </div>
  );
}

function QueryState({ loading, failed }: { loading: boolean; failed: boolean }) {
  const t = useT();
  if (loading) {
    return (
      <p role="status" className={styles.muted}>
        {t("common.loading")}
      </p>
    );
  }
  if (failed) return <p className={styles.errorText}>{t("ticket.rail.error")}</p>;
  return null;
}

function AssignmentBody({ ticket, group }: { ticket: Ticket; group: AssignmentGroup | undefined }) {
  const t = useT();
  const people = usePeople(ticket);
  const assignee = ticket.assigneeId ?? undefined;
  return (
    <dl className={styles.railFacts}>
      <div className={styles.fact}>
        <dt>{t("ticket.header.group")}</dt>
        <dd>
          <MaskedOr ticket={ticket} field="assignmentGroupId">
            {group?.name ?? ticket.assignmentGroupId ?? t("ticket.header.notShown")}
          </MaskedOr>
        </dd>
      </div>
      <div className={styles.fact}>
        <dt>{t("ticket.assignment.assignee")}</dt>
        <dd>
          <MaskedOr ticket={ticket} field="assigneeId">
            {assignee === undefined
              ? t("ticket.assignment.unassigned")
              : assignee === people.me
                ? t("ticket.assignment.me", { name: people.name(assignee) })
                : people.name(assignee)}
          </MaskedOr>
        </dd>
      </div>
      {isMasked(ticket, "requesterId") ? (
        <div className={styles.fact}>
          <dt>{t("ticket.overview.requester")}</dt>
          <dd>
            <CidPlaceholder />
          </dd>
        </div>
      ) : ticket.requesterId == null ? null : (
        <div className={styles.fact}>
          <dt>{t("ticket.overview.requester")}</dt>
          <dd>{people.name(ticket.requesterId)}</dd>
        </div>
      )}
    </dl>
  );
}

function ChildrenBody({ ticket }: { ticket: Ticket }) {
  const t = useT();
  const children = useQuery(childTicketsQueryOptions(ticket.id));
  if (children.data === undefined) {
    if (isForbidden(children.error)) {
      return <p className={styles.muted}>{t("ticket.rail.notForRole")}</p>;
    }
    return <QueryState loading={children.isPending} failed={children.isError} />;
  }
  const rows = children.data.filter((child) => child.id !== ticket.id);
  if (rows.length === 0) return <p className={styles.muted}>{t("ticket.children.none")}</p>;
  return (
    <ul className={styles.railList}>
      {rows.map((child) => (
        <li key={child.id}>
          <TicketLink ticketId={child.id} />{" "}
          <Badge tone="info">{label(t, "state", child.state)}</Badge>
          <p className={styles.muted}>
            {isMasked(child, "title") ? <CidPlaceholder /> : child.title}
          </p>
        </li>
      ))}
    </ul>
  );
}

/** The suggested next steps, then the ActionPanel that runs catalog actions with the suggested targets prefilled (VS-035). */
function SuggestionsBody({
  ticketId,
  suggestions,
}: {
  ticketId: string;
  suggestions: readonly Suggestion[] | undefined;
}) {
  const t = useT();
  const actions = useQuery(actionsQueryOptions);
  const listed = withCatalog(suggestions ?? [], actions.data ?? []);
  return (
    <>
      {isForbidden(actions.error) ? (
        <p className={styles.muted}>{t("ticket.rail.notForRole")}</p>
      ) : suggestions === undefined || actions.data === undefined ? (
        <QueryState loading={!actions.isError} failed={actions.isError} />
      ) : listed.length === 0 ? (
        <p className={styles.muted}>{t("ticket.suggestions.none")}</p>
      ) : (
        <ul className={styles.railList}>
          {listed.map((s) => (
            <li key={s.actionId}>
              <strong>{s.action.title}</strong>{" "}
              <Badge tone={s.action.riskClass === "low" ? "neutral" : "warning"}>
                {t("ticket.suggestions.risk", { risk: label(t, "riskClass", s.action.riskClass) })}
              </Badge>
              <p className={styles.muted}>{t(`ticket.suggestions.reason.${s.reason}`)}</p>
            </li>
          ))}
        </ul>
      )}
      <ActionPanel
        ticketId={ticketId}
        presetParams={presetParams(suggestions ?? [])}
        headingLevel={3}
      />
    </>
  );
}

export interface RightRailProps {
  ticket: Ticket;
  sections: readonly ContextSection[] | undefined;
  group: AssignmentGroup | undefined;
  suggestions: readonly Suggestion[] | undefined;
}

/**
 * The reporting duty as one line ("FINMA Initial report: 3 h left", "Assessment open (3)");
 * the card opens on demand, and by itself while a deadline is overdue or due within a day.
 * Until the user chooses, the card follows the urgency (it opens when the data arrives).
 * Once open it stays open: the submission that meets the urgent deadline must not close
 * the card the user is working in (GP-005).
 */
function ReportingDisclosure({ ticketId }: { ticketId: string }) {
  const t = useT();
  const detailsId = useId();
  const obligations = useQuery(obligationsQueryOptions(ticketId));
  const regimes = useQuery(regimesQueryOptions);
  const now = useNow(60_000);
  const summary =
    obligations.data === undefined
      ? undefined
      : reportingSummary(obligations.data, regimes.data, now, t);
  const urgent = summary?.urgent ?? false;
  const [choice, setChoice] = useState<boolean | undefined>(undefined);
  const [opened, setOpened] = useState(false);
  if (urgent && !opened) setOpened(true);
  const expanded = choice ?? opened;
  return (
    <>
      <div className={styles.reportingSummary}>
        {summary === undefined ? null : (
          <span className={urgent ? styles.errorText : styles.muted}>{summary.text}</span>
        )}
        <button
          type="button"
          className={styles.linkButton}
          aria-expanded={expanded}
          aria-controls={detailsId}
          onClick={() => setChoice(!expanded)}
        >
          {t(expanded ? "ticket.rail.reportingHide" : "ticket.rail.reportingShow")}
        </button>
      </div>
      <div id={detailsId} hidden={!expanded}>
        {expanded ? <ReportingCard ticketId={ticketId} headingLevel={2} compact hideTitle /> : null}
      </div>
    </>
  );
}

/**
 * Right rail, one window per card (ADR 0020 U1): next steps (suggested actions with
 * ActionPanel, VS-035), assignment, just-in-time access (AccessCard, VS-036), child tasks
 * and, last and collapsed to one line, the reporting clocks (ReportingCard, VS-037,
 * compact). Each card loads on its own; a failure shows in that card only. See README.md.
 *
 * Next steps, assignment, privileged access, child tasks, reporting, then the slots for
 * recent runs and anything else. A card the caller may not read (403) is left out, and so
 * is a card with nothing in it for this work item: reporting without any regime, access
 * without a target or session, child tasks of a work item that is not a case.
 *
 * The access card is the access feature's (VS-036): Connect per target and every session.
 * It brings its own "Privileged access" region and heading, one level down. The reporting
 * card is the compliance feature's (VS-037), collapsed to one line; its own region
 * "Reporting duty" exists only while it is shown.
 */
export function RightRail(props: RightRailProps) {
  const { ticket, sections } = props;
  const t = useT();
  const common = { ticket, sections };
  const failed = <p className={styles.muted}>{t("ticket.slot.failed")}</p>;
  const obligations = useQuery(obligationsQueryOptions(ticket.id));
  const sessions = useAccessSessions(ticket.id);
  const children = useQuery(childTicketsQueryOptions(ticket.id));
  const targets = accessTargets(sections);
  const showReporting =
    !isForbidden(obligations.error) &&
    (obligations.data === undefined ? isCase(ticket.type) : obligations.data.length > 0);
  const showAccess =
    !isForbidden(sessions.error) && (targets.length > 0 || (sessions.data?.length ?? 0) > 0);
  const childCount = (children.data ?? []).filter((child) => child.id !== ticket.id).length;
  const showChildren = !isForbidden(children.error) && (isCase(ticket.type) || childCount > 0);

  return (
    <aside className={styles.rail} aria-label={t("ticket.rail.label")}>
      <RailCard
        id="ticket-rail-suggestions"
        windowId="ticket.next-steps"
        title={t("ticket.rail.suggestions")}
        icon="steps"
        slot="rail.suggestedActions"
        {...common}
      >
        <SuggestionsBody ticketId={ticket.id} suggestions={props.suggestions} />
      </RailCard>
      <RailCard
        id="ticket-rail-assignment"
        windowId="ticket.assignment"
        title={t("ticket.rail.assignment")}
        icon="list"
        {...common}
      >
        <AssignmentBody ticket={ticket} group={props.group} />
      </RailCard>
      {showAccess ? (
        <RailCard
          id="ticket-rail-access"
          windowId="ticket.access"
          title={t("ticket.rail.access")}
          icon="key"
          slot="rail.access"
          {...common}
        >
          <AccessCard ticketId={ticket.id} targets={targets} headingLevel={3} />
        </RailCard>
      ) : null}
      {showChildren ? (
        <RailCard
          id="ticket-rail-children"
          windowId="ticket.children"
          title={t("ticket.rail.children")}
          icon="list"
          {...common}
        >
          <ChildrenBody ticket={ticket} />
        </RailCard>
      ) : null}
      {showReporting ? (
        <RailCard
          id="ticket-rail-reporting"
          windowId="ticket.reporting"
          title={t("ticket.rail.reportingWindow")}
          icon="reporting"
          note={t("ticket.rail.reportingNote")}
          slot="rail.reporting"
          {...common}
        >
          <ReportingDisclosure ticketId={ticket.id} />
        </RailCard>
      ) : null}
      <Slot name="rail.recentRuns" ticket={ticket} sections={sections} failed={failed} />
      <Slot name="rail.end" ticket={ticket} sections={sections} failed={failed} />
    </aside>
  );
}

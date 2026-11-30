import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect } from "react";
import { Navigate, useNavigate, useParams, useSearch } from "@tanstack/react-router";

import { useT } from "../i18n";
import { insiderRoutePaths, isInsiderCaseId } from "../insider/paths";
import { Button } from "../ui";
import { ApiError } from "../shell/api";
import { routePaths } from "../shell/paths";
import { BrowseNav } from "./BrowseNav";
import { ContextTabs } from "./ContextTabs";
import { obligationsQueryOptions, regimesQueryOptions } from "../compliance";
import {
  assignmentGroupsQueryOptions,
  connectorsQueryOptions,
  ticketContextQueryOptions,
  ticketQueryOptions,
  workflowsQueryOptions,
} from "./queries";
import { MaskedLegalHolds } from "./MaskedOr";
import { RightRail } from "./RightRail";
import { HuntSection } from "./HuntSection";
import { Slot, SlotBoundary } from "./slots";
import { suggestActions, type Suggestion } from "./suggestions";
import { TicketHeader } from "./TicketHeader";
import styles from "./TicketPage.module.css";
import { useAssignToMe } from "./AssignToMe";
import { usePeople } from "./people";
import { SummaryStrip } from "./SummaryStrip";
import { visibleTabs } from "./tabs";
import { isTabId, type ContextSection, type TabId, type Ticket } from "./types";
import { isCase, workflowFor } from "./workflow";

/**
 * The ticket page (/tickets/$ticketId) as windows (ADR 0020 U1, U3): the breadcrumb and
 * Previous/Next, the header panel, then the Summary window of a case, the Context window
 * with the tabs this work item type shows, the main slot (hunts, Activity) and the right
 * rail's windows, plus the page's keys. Nothing on a work item can be hidden (U2). Only
 * the ticket itself is required; every other request degrades its own part.
 *
 * ADR 0029 IR3 (AN-025): an insider case is read only through its own routes; getTicket
 * answers 404 for it. Its page is the case page, before any request is made here.
 */
export function TicketPage() {
  const { ticketId = "" } = useParams({ strict: false });
  if (isInsiderCaseId(ticketId)) {
    return <Navigate to={insiderRoutePaths.case} params={{ ticketId }} replace />;
  }
  return <TicketPageView ticketId={ticketId} />;
}

function TicketPageView({ ticketId }: { ticketId: string }) {
  const search: { tab?: unknown } = useSearch({ strict: false });
  const navigate = useNavigate();
  const tab: TabId = isTabId(search.tab) ? search.tab : "overview";
  const t = useT();

  const ticket = useQuery(ticketQueryOptions(ticketId));
  const context = useQuery({ ...ticketContextQueryOptions(ticketId), enabled: ticket.isSuccess });

  if (ticket.data === undefined) {
    if (ticket.isPending) {
      return (
        <p role="status" className={styles.muted}>
          {t("common.loading")}
        </p>
      );
    }
    const notFound = ticket.error instanceof ApiError && [403, 404].includes(ticket.error.status);
    return (
      <div className={styles.pageError} role="alert">
        <h1 className={styles.title}>
          {t(notFound ? "ticket.page.notFoundTitle" : "ticket.page.errorTitle")}
        </h1>
        <p className={styles.muted}>
          {t(notFound ? "ticket.page.notFoundBody" : "ticket.page.errorBody", { ticketId })}
        </p>
        {notFound ? null : (
          <Button variant="primary" onClick={() => void ticket.refetch()}>
            {t("common.retry")}
          </Button>
        )}
      </div>
    );
  }

  return (
    <TicketWorkspace
      ticket={ticket.data}
      sections={context.data}
      contextFailed={context.isError && context.data === undefined}
      onRetryContext={() => void context.refetch()}
      tab={tab}
      onSelectTab={(next) =>
        void navigate({
          to: routePaths.ticket,
          params: { ticketId },
          search: (previous: Record<string, unknown>) => {
            const rest = Object.fromEntries(
              Object.entries(previous).filter(([key]) => key !== "tab"),
            );
            return next === "overview" ? rest : { ...rest, tab: next };
          },
          replace: true,
        })
      }
    />
  );
}

interface WorkspaceProps {
  ticket: Ticket;
  sections: readonly ContextSection[] | undefined;
  contextFailed: boolean;
  onRetryContext: () => void;
  tab: TabId;
  onSelectTab: (tab: TabId) => void;
}

/** True for a field, an editable element or anything inside an open dialog. */
function ignoresShortcuts(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  if (["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName)) return true;
  return target.closest("[role=dialog]") !== null;
}

/**
 * Keys of the ticket page: 1–9 open the visible tabs, `c` focuses the comment box, `a`
 * assigns the work item to the caller (with the same confirmation as the button). Approve,
 * run and state changes are never bound to a key (docs/history/knots/KNOTS_PROGRESS.md, UX plan).
 * `visibleTabsJoined` is the visible tabs joined by commas, so the effect only
 * resubscribes when they change.
 */
function useTicketShortcuts(
  visibleTabsJoined: string,
  openTab: (tab: TabId) => void,
  assignToMe: () => void,
) {
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) return;
      if (ignoresShortcuts(event.target) || document.querySelector("[role=dialog]") !== null) {
        return;
      }
      const digit = /^[1-9]$/.test(event.key) ? Number(event.key) : undefined;
      if (digit !== undefined) {
        const tab = visibleTabsJoined.split(",").filter(isTabId)[digit - 1];
        if (tab === undefined) return;
        event.preventDefault();
        openTab(tab);
        return;
      }
      if (event.key === "c") {
        const composer = document.querySelector<HTMLTextAreaElement>(
          "[data-activity-feed] textarea",
        );
        if (composer === null) return;
        event.preventDefault();
        composer.focus();
        return;
      }
      if (event.key === "a") {
        event.preventDefault();
        assignToMe();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [visibleTabsJoined, openTab, assignToMe]);
}

/** Without a context (it failed), there is nothing to suggest rather than "loading". */
function suggestionsFor(
  sections: readonly ContextSection[] | undefined,
  contextFailed: boolean,
): Suggestion[] | undefined {
  if (sections !== undefined) return suggestActions(sections);
  return contextFailed ? [] : undefined;
}

/** After the URL changed, the tab is rendered as selected: move focus onto it. */
function focusTabOnceSelected(tab: TabId): void {
  window.setTimeout(() => document.getElementById(`ticket-tab-${tab}`)?.focus(), 0);
}

function TicketWorkspace(props: WorkspaceProps) {
  const { ticket: data, sections, tab, onSelectTab } = props;
  const t = useT();
  const workflows = useQuery(workflowsQueryOptions);
  const connectors = useQuery(connectorsQueryOptions);
  const groups = useQuery(assignmentGroupsQueryOptions);
  const obligations = useQuery(obligationsQueryOptions(data.id));
  const regimes = useQuery(regimesQueryOptions);
  const people = usePeople(data);
  const assign = useAssignToMe(data, people);
  const workflow = workflowFor(workflows.data, data.type);
  const suggestions = suggestionsFor(sections, props.contextFailed);
  const tabs = visibleTabs(data, sections);
  const tabKey = tabs.join(",");

  const openTab = useCallback(
    (next: TabId) => {
      onSelectTab(next);
      focusTabOnceSelected(next);
    },
    [onSelectTab],
  );
  useTicketShortcuts(tabKey, openTab, assign.request);

  const group = groups.data?.find((g) => g.id === data.assignmentGroupId);

  return (
    <div className={styles.page}>
      <BrowseNav ticket={data} group={group} />
      <TicketHeader
        ticket={data}
        sections={sections}
        connectors={connectors.data}
        groups={groups.data}
        obligations={obligations.data}
        regimes={regimes.data}
        workflow={workflow}
        workflowLoading={workflows.isPending}
        people={people}
        assign={assign}
      />
      <div className={styles.layout}>
        <div className={styles.mainColumn}>
          {isCase(data.type) ? (
            <SummaryStrip
              ticket={data}
              sections={sections}
              connectors={connectors.data}
              onOpenTab={openTab}
              asWindow
            />
          ) : null}
          <ContextTabs
            ticket={data}
            sections={sections}
            connectors={connectors.data}
            failed={props.contextFailed}
            onRetry={props.onRetryContext}
            tabs={tabs}
            selected={tab}
            onSelect={onSelectTab}
          />
          <MaskedLegalHolds ticket={data} />
          <Slot
            name="main.afterContext"
            ticket={data}
            sections={sections}
            failed={<p className={styles.muted}>{t("ticket.slot.failed")}</p>}
          >
            <SlotBoundary fallback={<p className={styles.muted}>{t("ticket.slot.failed")}</p>}>
              <HuntSection ticket={data} sections={sections} />
            </SlotBoundary>
          </Slot>
        </div>
        <RightRail ticket={data} sections={sections} group={group} suggestions={suggestions} />
      </div>
    </div>
  );
}

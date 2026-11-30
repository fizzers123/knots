import {
  keepPreviousData,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import type { ApprovalDecision, QueueKind, SortOrder, TicketSort } from "@vibesoar/contracts-ts";
import { useCallback, useId, useMemo, useRef, useState } from "react";

import { useT, type Translate } from "../i18n";
import { InsiderStubRows } from "../insider";
import { tagsQueryOptions } from "../tags/api";
import { mayReadTags } from "../tags/model";
import { ApiError } from "../shell/api";
import { useDisplayName } from "../shell/people";
import { queuesQueryOptions, type Queue } from "../shell/queries";
import { visuallyHidden } from "../styles/classes";
import { Button, PageHeader, Window, type Crumb } from "../ui";
import { AssignDialog } from "./AssignDialog";
import { columnOfSort, visibleColumns } from "./columns";
import { DecisionDialog } from "./DecisionDialog";
import { FilterBar } from "./FilterBar";
import { useListLocation } from "./listLocation";
import styles from "./QueuePage.module.css";
import {
  assignToUser,
  isQueueId,
  meQueryOptions,
  queueTicketsQueryOptions,
  teamsQueryOptions,
  workflowsQueryOptions,
  type Ticket,
} from "./queries";
import { offersQuickViews, QuickViews } from "./QuickViews";
import {
  clearFilters,
  effectiveSort,
  hasFilters,
  otherParams,
  parseListSearch,
  toQueryParams,
  toUrlSearch,
  type ListSearch,
  type SearchRecord,
} from "./search";
import { useNow } from "./SlaBadge";
import { ViewMenu } from "./ViewMenu";
import { useViewPrefs } from "./viewPrefs";
import { WorkItemTable } from "./WorkItemTable";

interface PendingDecision {
  ticket: Ticket;
  decision: ApprovalDecision;
  trigger: HTMLElement;
}

interface PendingAssign {
  ticket: Ticket;
  trigger: HTMLElement;
}

function NotFound() {
  const t = useT();
  return (
    <div className={styles.page}>
      <PageHeader title={t("queues.notFound.title")} description={t("queues.notFound.body")} />
    </div>
  );
}

function Problem({ messageKey, onRetry }: { messageKey: string; onRetry?: () => void }) {
  const t = useT();
  return (
    <div className={styles.alert} role="alert">
      <p>{t(messageKey)}</p>
      {onRetry !== undefined && <Button onClick={onRetry}>{t("common.retry")}</Button>}
    </div>
  );
}

/**
 * The breadcrumb follows the sidebar (ADR 0020 U3): a team queue sits under its topic
 * (`Queue.topic`, headings `shell.topic.<topic>`), a personal queue under "My work". A team
 * queue without a topic breaks the RD-001 contract; like the sidebar in production, it is
 * shown under My work rather than without a trail.
 */
export function queueCrumbs(t: Translate, queue: Queue): Crumb[] {
  const topic = queue.kind === "group" ? (queue.topic ?? null) : null;
  return [
    { label: topic === null ? t("shell.nav.myWork") : t(`shell.topic.${topic}`) },
    { label: queue.name },
  ];
}

/**
 * The work item list of one queue (KN-020, RD-020): the page header (breadcrumb, title and
 * count), then one window with the filter bar, view menu, quick views, the table and cursor
 * paging, and a live region that announces new results. Filters and sort come from the URL
 * (search.ts); columns and density are per viewer (viewPrefs.ts).
 */
export function QueuePage({ queueId }: { queueId: string }) {
  const valid = isQueueId(queueId);
  return valid ? <QueueView key={queueId} queueId={queueId} /> : <NotFound />;
}

/**
 * The list view from the URL, and a setter that writes it back (other params kept). The
 * list's own URL (listLocation.ts): while a work item opens, the list keeps its view.
 */
function useListSearch() {
  const navigate = useNavigate();
  const raw: unknown = useListLocation().search;
  const record = typeof raw === "object" && raw !== null ? (raw as SearchRecord) : {};
  const key = JSON.stringify(toUrlSearch(parseListSearch(record)));
  const searchStablePerUrl = useMemo(() => parseListSearch(JSON.parse(key) as SearchRecord), [key]);
  const setSearch = useCallback(
    (next: ListSearch, options: { replace?: boolean } = {}) => {
      void navigate({
        to: ".",
        search: (previous: SearchRecord) => ({ ...otherParams(previous), ...toUrlSearch(next) }),
        replace: options.replace === true,
      });
    },
    [navigate],
  );
  return [searchStablePerUrl, setSearch] as const;
}

function emptyMessage(t: Translate, search: ListSearch, kind: QueueKind): string {
  if (hasFilters(search)) return t("queues.empty.filtered");
  if (search.status === "open" && kind !== "group") return t(`queues.empty.${kind}`);
  return t(`queues.empty.${search.status}`);
}

/**
 * The heading's count: "6 of 12 work items" while filters narrow the open list, the view's
 * total under Closed or All, else the queue's count from `GET /queues`. The queue's own count
 * leaves test items out, so with them shown the view's total counts.
 */
export function headingCount(
  t: Translate,
  search: ListSearch,
  queueCount: number,
  total: number | null,
): string {
  if (total === null) return t("queues.count", { count: queueCount });
  if (search.includeTesting) return t("queues.count", { count: total });
  if (search.status === "open" && hasFilters(search)) {
    return t("queues.countOf", { shown: total, count: queueCount });
  }
  return t("queues.count", { count: search.status === "open" ? queueCount : total });
}

/** Keeps the previous rows while a new filter or sort loads, so focus and scroll stay. */
const KEEP_ROWS_WHILE_THE_NEXT_VIEW_LOADS = keepPreviousData;

/**
 * Focus goes back to the button that opened a dialog, or to the heading when a refetch
 * removed that row.
 */
function returnFocusAfterDialog(trigger: HTMLElement | undefined, focusTitle: () => void): void {
  queueMicrotask(() => {
    if (trigger?.isConnected === true) trigger.focus();
    else focusTitle();
  });
}

/**
 * What screen readers hear once a new filter or sort has arrived. The live region keeps its
 * text while the next view loads, so it only speaks on a change.
 */
function resultsAnnouncement(
  t: Translate,
  count: number,
  sort: TicketSort,
  order: SortOrder,
): string {
  return t("queues.results.sorted", {
    results: t("queues.results", { count }),
    column: t(`queues.column.${columnOfSort(sort) ?? "created"}`),
    direction: t(`queues.order.${order}`),
  });
}

function errorKey(error: unknown): string {
  if (error instanceof ApiError && error.status === 403) return "queues.forbidden";
  if (error instanceof ApiError && error.status === 404) return "queues.notFound.body";
  if (error instanceof ApiError && error.status === 422) return "queues.invalidView";
  return "queues.error";
}

function QueueView({ queueId }: { queueId: string }) {
  const queues = useQuery(queuesQueryOptions);
  const queue = queues.data?.find((candidate) => candidate.id === queueId);
  const t = useT();

  if (queues.isPending) {
    return (
      <p className={styles.muted} role="status">
        {t("queues.loading")}
      </p>
    );
  }
  if (queues.isError) {
    return <Problem messageKey="queues.error" onRetry={() => void queues.refetch()} />;
  }
  if (queue === undefined) {
    return <NotFound />;
  }
  return <QueueList queue={queue} />;
}

/**
 * One queue's list. The page title is the focus target after a dialog closes; the kit's
 * titleRef makes the h1 focusable (tabindex -1, not in the tab order), and a decided row
 * usually leaves the queue, so focus moves to the heading then. No session means no actions
 * (deny by default); the list still shows, and team names (team column, filter options) are
 * optional too. The list is one window that cannot be hidden: work is never hidden (ADR 0020
 * U2). A team queue also shows the insider case stubs of its view beside the items (AN-025).
 */
function QueueList({ queue }: { queue: Queue }) {
  const t = useT();
  const now = useNow();
  const titleId = useId();
  const titleRef = useRef<HTMLHeadingElement>(null);
  const focusTitle = useCallback(() => titleRef.current?.focus(), []);
  const [notice, setNotice] = useState("");
  const [announcement, setAnnouncement] = useState("");
  const [pending, setPending] = useState<PendingDecision | null>(null);
  const [pendingAssign, setPendingAssign] = useState<PendingAssign | null>(null);
  const queryClient = useQueryClient();
  const [search, setSearch] = useListSearch();
  const [prefs, setPrefs] = useViewPrefs();

  const me = useQuery(meQueryOptions);
  const teams = useQuery(teamsQueryOptions);
  const workflows = useQuery(workflowsQueryOptions);
  const tags = useQuery({ ...tagsQueryOptions, enabled: mayReadTags(me.data?.user.roles) });
  const params = useMemo(() => toQueryParams(search), [search]);
  const tickets = useInfiniteQuery({
    ...queueTicketsQueryOptions(queue.id, params),
    placeholderData: KEEP_ROWS_WHILE_THE_NEXT_VIEW_LOADS,
  });

  const { sort, order } = effectiveSort(search);
  const onSort = useCallback(
    (nextSort: TicketSort, nextOrder: SortOrder) =>
      setSearch({ ...search, sort: nextSort, order: nextOrder }),
    [search, setSearch],
  );

  const teamNames = useMemo(
    () => new Map((teams.data ?? []).map((team) => [team.id, team.name])),
    [teams.data],
  );
  const teamName = useCallback((id: string) => teamNames.get(id) ?? id, [teamNames]);
  const personName = useDisplayName();

  const user = me.data?.user;
  const assign = useMutation({
    mutationFn: ({ ticket, userId }: { ticket: Ticket; userId: string }) =>
      assignToUser(ticket.id, userId),
    onSuccess: async (_result, { ticket }) => {
      setNotice(t("queues.assign.done", { id: ticket.id }));
      await queryClient.invalidateQueries({ queryKey: ["queues"] });
    },
    onError: (_error, { ticket }) => setNotice(t("queues.assign.error", { id: ticket.id })),
  });
  const onAssign = useCallback(
    (ticket: Ticket, trigger: HTMLElement) => {
      if (user === undefined) return;
      const holder = ticket.assigneeId ?? null;
      const takesOverFromColleague = holder !== null && holder !== user.id;
      if (takesOverFromColleague) {
        setPendingAssign({ ticket, trigger });
        return;
      }
      assign.mutate({ ticket, userId: user.id });
    },
    [assign, user],
  );
  const closeAssign = useCallback(() => {
    const trigger = pendingAssign?.trigger;
    setPendingAssign(null);
    returnFocusAfterDialog(trigger, focusTitle);
  }, [focusTitle, pendingAssign]);
  const confirmAssign = useCallback(() => {
    if (pendingAssign !== null && user !== undefined) {
      assign.mutate({ ticket: pendingAssign.ticket, userId: user.id });
    }
    closeAssign();
  }, [assign, closeAssign, pendingAssign, user]);

  const onDecide = useCallback(
    (ticket: Ticket, decision: ApprovalDecision, trigger: HTMLElement) =>
      setPending({ ticket, decision, trigger }),
    [],
  );
  const trigger = pending?.trigger;
  const closeDialog = useCallback(() => {
    setPending(null);
    returnFocusAfterDialog(trigger, focusTitle);
  }, [focusTitle, trigger]);
  const onDecided = useCallback(
    (message: string) => {
      setNotice(message);
      setPending(null);
      queueMicrotask(focusTitle);
    },
    [focusTitle],
  );

  const items = useMemo(
    () => tickets.data?.pages.flatMap((page) => page.items) ?? [],
    [tickets.data],
  );
  const total = tickets.data?.pages[0]?.total ?? null;
  const settled = tickets.isSuccess && !tickets.isPlaceholderData;
  const count = total ?? items.length;

  const latest = settled ? resultsAnnouncement(t, count, sort, order) : null;
  if (latest !== null && latest !== announcement) setAnnouncement(latest);

  const sortTheViewerChose = search.sort;
  const columns = visibleColumns(prefs.columns, sortTheViewerChose);
  const showTable = items.length > 0;

  const sortNote = t("queues.window.note", {
    column: t(`queues.column.${columnOfSort(sort) ?? "created"}`),
    direction: t(`queues.order.${order}`),
  });

  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={queueCrumbs(t, queue)}
        title={queue.name}
        titleId={titleId}
        titleRef={titleRef}
        description={<p className={styles.count}>{headingCount(t, search, queue.count, total)}</p>}
      />

      <p className={styles.notice} role="status">
        {notice}
      </p>
      <p className={visuallyHidden} role="status" aria-live="polite">
        {announcement}
      </p>

      <Window
        id="queues.list"
        title={t("queues.window.title")}
        icon="queue"
        note={sortNote}
        initiallyActive
      >
        <div className={styles.toolbar}>
          <FilterBar
            search={search}
            onChange={setSearch}
            queueKind={queue.kind}
            teams={teams.data}
            workflows={workflows.data}
            user={me.data?.user}
            personName={personName}
            tags={tags.data}
          />
          <ViewMenu prefs={prefs} onPrefs={setPrefs} sort={sort} order={order} onSort={onSort} />
        </div>
        {offersQuickViews(queue.kind) && <QuickViews search={search} onChange={setSearch} />}

        {tickets.isPending && (
          <p className={styles.muted} role="status">
            {t("queues.loading")}
          </p>
        )}
        {tickets.isError && items.length === 0 && (
          <Problem messageKey={errorKey(tickets.error)} onRetry={() => void tickets.refetch()} />
        )}
        {settled && items.length === 0 && (
          <div className={styles.empty}>
            <p className={styles.muted}>{emptyMessage(t, search, queue.kind)}</p>
            {hasFilters(search) && (
              <Button onClick={() => setSearch(clearFilters(search))}>
                {t("queues.filter.clear")}
              </Button>
            )}
          </div>
        )}

        {showTable && (
          <WorkItemTable
            caption={t("queues.table.caption", { name: queue.name })}
            items={items}
            columns={columns}
            density={prefs.density}
            sort={sort}
            order={order}
            onSort={onSort}
            teamName={teamName}
            personName={personName}
            user={user}
            now={now}
            busy={tickets.isFetching}
            onAssign={onAssign}
            assigningId={assign.isPending ? assign.variables.ticket.id : undefined}
            onDecide={onDecide}
            routedApprovals={queue.kind === "approvals"}
            tags={tags.data}
          />
        )}

        {showTable && (
          <div className={styles.footer}>
            {total !== null && (
              <p className={styles.muted}>{t("queues.shown", { shown: items.length, total })}</p>
            )}
            {tickets.isPlaceholderData && <p className={styles.muted}>{t("queues.updating")}</p>}
            {tickets.isFetchNextPageError && <Problem messageKey="queues.loadMoreError" />}
            {tickets.hasNextPage && !tickets.isPlaceholderData && (
              <Button
                disabled={tickets.isFetchingNextPage}
                onClick={() => void tickets.fetchNextPage()}
              >
                {tickets.isFetchingNextPage ? t("queues.loadingMore") : t("queues.loadMore")}
              </Button>
            )}
          </div>
        )}

        {queue.kind === "group" && <InsiderStubRows params={params} teamName={teamName} />}
      </Window>

      {pendingAssign !== null && (
        <AssignDialog
          ticket={pendingAssign.ticket}
          assigneeName={personName(pendingAssign.ticket.assigneeId ?? "")}
          onConfirm={confirmAssign}
          onClose={closeAssign}
        />
      )}
      {pending !== null && (
        <DecisionDialog
          ticket={pending.ticket}
          decision={pending.decision}
          onClose={closeDialog}
          onDecided={onDecided}
        />
      )}
    </div>
  );
}

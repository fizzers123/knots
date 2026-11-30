import { QueryErrorResetBoundary, useQuery, useSuspenseQuery } from "@tanstack/react-query";
import { Link, useRouterState } from "@tanstack/react-router";
import {
  Component,
  forwardRef,
  useId,
  useState,
  type KeyboardEvent,
  type MouseEvent,
  type ReactNode,
} from "react";

import { meQueryOptions } from "../home/queries";
import { personalQueueKey } from "../home/menu";
import { useT } from "../i18n";
import { visuallyHidden } from "../styles/classes";
import { ticketQueryOptions } from "../ticket/queries";
import { Layer } from "../ui";
import {
  currentEntry,
  entryKey,
  groupOf,
  type SidebarEntry,
  type SidebarGroup,
  type SidebarGroupId,
} from "./groupSidebar";
import { useNavigation } from "./navigation";
import { routePaths } from "./paths";
import { readGroupFlags, storeGroupFlag, type GroupFlags } from "./sidebarState";
import styles from "./Sidebar.module.css";

export interface SidebarProps {
  id: string;
  open: boolean;
  /** Called after a link is followed or Escape is pressed (closes the mobile drawer). */
  onClose: (reason: "navigate" | "escape") => void;
}

/** TanStack marks exact matches itself; `currentEntry` decides every other case. */
const ACTIVE_OPTIONS = { exact: true, includeSearch: false } as const;
const NO_ACTIVE_PROPS = {};

function Count({ count, spokenKey }: { count: number; spokenKey: string }) {
  const t = useT();
  return (
    <>
      {" "}
      <span className={styles.count} aria-hidden="true">
        {t("shell.nav.count", { count })}
      </span>
      <span className={visuallyHidden}>{t(spokenKey, { count })}</span>
    </>
  );
}

function Entry({ entry, current }: { entry: SidebarEntry; current: boolean }) {
  const t = useT();
  const ariaCurrent = current ? ("page" as const) : undefined;
  if (entry.kind === "queue") {
    const key = personalQueueKey(entry.queue);
    return (
      <li>
        <Link
          to={routePaths.queue}
          params={{ queueId: entry.queue.id }}
          className={styles.link}
          activeOptions={ACTIVE_OPTIONS}
          activeProps={NO_ACTIVE_PROPS}
          aria-current={ariaCurrent}
        >
          <span className={styles.linkText}>{key === undefined ? entry.queue.name : t(key)}</span>
          <Count count={entry.queue.count} spokenKey="home.nav.queueCount" />
        </Link>
      </li>
    );
  }
  return (
    <li>
      <Link
        to={entry.to}
        {...(entry.params === undefined ? {} : { params: entry.params })}
        className={styles.link}
        activeOptions={ACTIVE_OPTIONS}
        activeProps={NO_ACTIVE_PROPS}
        aria-current={ariaCurrent}
      >
        <span className={styles.linkText}>{t(entry.labelKey, entry.labelParams)}</span>
        {entry.count !== undefined && (
          <Count count={entry.count} spokenKey="shell.nav.waitingCount" />
        )}
      </Link>
    </li>
  );
}

interface QueueState {
  isPending: boolean;
  isError: boolean;
  isEmpty: boolean;
  retry: () => void;
}

function QueueStatus({ state }: { state: QueueState }) {
  const t = useT();
  if (state.isPending) {
    return (
      <p className={styles.message} role="status">
        {t("shell.nav.queuesLoading")}
      </p>
    );
  }
  if (state.isError) {
    return (
      <div className={styles.message} role="alert">
        <p>{t("shell.nav.queuesError")}</p>
        <button type="button" className={styles.retry} onClick={state.retry}>
          {t("common.retry")}
        </button>
      </div>
    );
  }
  if (state.isEmpty) return <p className={styles.message}>{t("shell.nav.queuesEmpty")}</p>;
  return null;
}

function EntryList({
  entries,
  current,
  labelledBy,
}: {
  entries: readonly SidebarEntry[];
  current: string | undefined;
  labelledBy?: string;
}) {
  return (
    <ul className={styles.list} aria-labelledby={labelledBy}>
      {entries.map((entry) => {
        const key = entryKey(entry);
        return <Entry key={key} entry={entry} current={key === current} />;
      })}
    </ul>
  );
}

interface GroupProps {
  group: SidebarGroup;
  open: boolean;
  onToggle: () => void;
  current: string | undefined;
  queueState: QueueState;
}

/** Folded: the list it controls stays, empty, so nothing hidden is found by text. */
function Group({ group, open, onToggle, current, queueState }: GroupProps) {
  const t = useT();
  const id = useId();
  const titleId = `${id}-title`;
  const bodyId = `nav-group-${group.id}`;
  const metaId = `${id}-meta`;
  const showTotal = !open && group.total > 0;
  const hasMeta = group.readOnly || showTotal;
  return (
    <section className={styles.group} aria-labelledby={titleId} data-group={group.id}>
      <div className={styles.head}>
        <h2 className={styles.heading}>
          <button
            type="button"
            className={styles.toggle}
            aria-expanded={open}
            aria-controls={bodyId}
            aria-describedby={hasMeta ? metaId : undefined}
            data-meta={group.readOnly ? "read-only" : showTotal ? "total" : undefined}
            onClick={onToggle}
          >
            <svg
              className={styles.chevron}
              viewBox="0 0 10 10"
              aria-hidden="true"
              focusable="false"
            >
              <path d="M1.5 3h7L5 7.5z" fill="currentColor" />
            </svg>
            <span id={titleId}>{t(group.labelKey)}</span>
          </button>
        </h2>
        {hasMeta && (
          <span id={metaId} className={styles.meta}>
            {group.readOnly && <span className={styles.readOnly}>{t("shell.nav.readOnly")}</span>}
            {showTotal && (
              <>
                <span className={styles.total} aria-hidden="true">
                  {t("shell.nav.count", { count: group.total })}
                </span>
                <span className={visuallyHidden}>
                  {t("shell.nav.groupTotal", { count: group.total })}
                </span>
              </>
            )}
          </span>
        )}
      </div>
      <div id={bodyId} className={styles.body} hidden={!open}>
        {open && (
          <>
            {group.queueStatus && <QueueStatus state={queueState} />}
            {group.entries.length > 0 && <EntryList entries={group.entries} current={current} />}
            {group.subgroups.map((sub) => {
              const subId = `${id}-${sub.id}`;
              return (
                <div key={sub.id} className={styles.subgroup}>
                  <h3 id={subId} className={styles.subheading}>
                    {sub.layer === undefined ? t(sub.labelKey) : <Layer layer={sub.layer} bare />}
                  </h3>
                  <EntryList entries={sub.entries} current={current} labelledBy={subId} />
                </div>
              );
            })}
          </>
        )}
      </div>
    </section>
  );
}

const TICKET_PATH = /^\/tickets\/([^/]+)\/?$/;

function safeDecode(segment: string | undefined): string | undefined {
  if (segment === undefined) return undefined;
  try {
    return decodeURIComponent(segment);
  } catch {
    return undefined;
  }
}

/** The team of the open work item, from the ticket page's own query (no extra call). */
function useTicketGroup(pathname: string): string | null | undefined {
  const ticketId = safeDecode(TICKET_PATH.exec(pathname)?.[1]);
  const ticket = useQuery({ ...ticketQueryOptions(ticketId ?? "-"), enabled: false });
  return ticketId === undefined ? undefined : ticket.data?.assignmentGroupId;
}

/**
 * Open groups: the person's choice (remembered), else the group's default. The group with
 * the current page opens whenever the person arrives on a page in it, even if they folded
 * it before; folding it again on that page is their choice and stays.
 */
function useOpenGroups(currentGroup: SidebarGroupId | undefined, pathname: string) {
  const [flags, setFlags] = useState<GroupFlags>(readGroupFlags);
  const [toggledOn, setToggledOn] = useState<Readonly<Record<string, string>>>({});
  const isOpen = (group: SidebarGroup) => {
    if (group.id === currentGroup && toggledOn[group.id] !== pathname) return true;
    return flags[group.id] ?? group.defaultOpen;
  };
  const toggle = (group: SidebarGroup) => {
    setFlags(storeGroupFlag(group.id, !isOpen(group)));
    setToggledOn((previous) => ({ ...previous, [group.id]: pathname }));
  };
  return { isOpen, toggle };
}

function Menu() {
  const me = useSuspenseQuery(meQueryOptions);
  const { roles, groupIds } = me.data.user;
  const { model, queues } = useNavigation({ roles, groupIds });
  const pathname = useRouterState({ select: (state) => state.location.pathname });
  const ticketGroup = useTicketGroup(pathname);
  const current = currentEntry(model, pathname, ticketGroup);
  const { isOpen, toggle } = useOpenGroups(groupOf(model, current), pathname);
  const queueState: QueueState = {
    isPending: queues.isPending,
    isError: queues.isError,
    isEmpty: queues.data?.length === 0,
    retry: () => void queues.refetch(),
  };
  return (
    <>
      {model.groups.map((group) => (
        <Group
          key={group.id}
          group={group}
          open={isOpen(group)}
          onToggle={() => toggle(group)}
          current={current}
          queueState={queueState}
        />
      ))}
    </>
  );
}

function MenuError({ onRetry }: { onRetry: () => void }) {
  const t = useT();
  return (
    <div className={styles.message} role="alert">
      <p>{t("home.nav.error")}</p>
      <button type="button" className={styles.retry} onClick={onRetry}>
        {t("common.retry")}
      </button>
    </div>
  );
}

interface BoundaryProps {
  onReset: () => void;
  children: ReactNode;
}

/** Catches a failed `GET /me` (or a broken contract), so the shell stays usable. */
class MenuBoundary extends Component<BoundaryProps, { failed: boolean }> {
  override state = { failed: false };

  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }

  retry = () => {
    this.props.onReset();
    this.setState({ failed: false });
  };

  override render() {
    return this.state.failed ? <MenuError onRetry={this.retry} /> : this.props.children;
  }
}

/**
 * The main navigation (KN-021, RD-003): one sidebar grouped by topic (ADR 0020 U3). The
 * groups come from `groupSidebar` over `buildMenu` (src/home/menu.ts), which mirrors the
 * policy; queue links come from `GET /queues`, which the API filters with the same policy.
 * The menu waits for `GET /me` (Suspense): without the caller's roles it cannot know what
 * to offer (deny by default).
 */
export const Sidebar = forwardRef<HTMLElement, SidebarProps>(function Sidebar(
  { id, open, onClose },
  ref,
) {
  const t = useT();

  const onClick = (event: MouseEvent<HTMLElement>) => {
    if (event.target instanceof Element && event.target.closest("a") !== null) {
      onClose("navigate");
    }
  };
  const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    if (event.key === "Escape" && open) {
      event.stopPropagation();
      onClose("escape");
    }
  };

  return (
    <nav
      ref={ref}
      id={id}
      className={styles.sidebar}
      data-open={open}
      aria-label={t("shell.nav.label")}
      tabIndex={-1}
      onClick={onClick}
      onKeyDown={onKeyDown}
    >
      <QueryErrorResetBoundary>
        {({ reset }) => (
          <MenuBoundary onReset={reset}>
            <Menu />
          </MenuBoundary>
        )}
      </QueryErrorResetBoundary>
    </nav>
  );
});

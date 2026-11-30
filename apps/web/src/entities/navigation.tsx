import { Link, useNavigate } from "@tanstack/react-router";
import {
  createContext,
  useCallback,
  useContext,
  useSyncExternalStore,
  type ReactNode,
} from "react";

import { routePaths } from "../shell/paths";
import {
  entityKeyOf,
  isWorkItemId,
  pushTrail,
  trailSearch,
  withDrawer,
  withPeek,
  type SearchRecord,
} from "./drawerState";
import { useEntityName } from "./queries";

let mountedHosts = 0;
const listeners = new Set<() => void>();

function emit(): void {
  for (const listener of listeners) listener();
}

/** Called by EntityDrawerHost on mount; returns the cleanup for unmount. */
export function registerDrawerHost(): () => void {
  mountedHosts += 1;
  emit();
  return () => {
    mountedHosts -= 1;
    emit();
  };
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function useDrawerHostMounted(): boolean {
  return useSyncExternalStore(
    subscribe,
    () => mountedHosts > 0,
    () => false,
  );
}

export type DrawerMode = "overlay" | "page";

export interface DrawerContextValue {
  mode: DrawerMode;
  /** The entity the drawer shows. */
  currentId: string;
  /** Entities walked through before it, oldest first. */
  trail: readonly string[];
}

const DrawerContext = createContext<DrawerContextValue | null>(null);

export function DrawerContextProvider({
  value,
  children,
}: {
  value: DrawerContextValue;
  children: ReactNode;
}) {
  return <DrawerContext.Provider value={value}>{children}</DrawerContext.Provider>;
}

/** What TanStack Router's <Link> and navigate() need. */
export interface EntityTarget {
  to: string;
  params?: Record<string, string>;
  search: (previous: SearchRecord) => SearchRecord;
  /** False for the drawer and the peek: the page underneath keeps its scroll position. */
  resetScroll?: boolean;
}

export function overlayTarget(entityId: string, trail: readonly string[]): EntityTarget {
  return {
    to: ".",
    search: (previous) => withDrawer(previous, entityId, trail),
    resetScroll: false,
  };
}

/** The side peek on the current page (`?peek=<ticketId>`); the page and its search stay. */
export function peekTarget(ticketId: string, trail: readonly string[]): EntityTarget {
  return { to: ".", search: (previous) => withPeek(previous, ticketId, trail), resetScroll: false };
}

/** The work item's own page, carrying the entity trail ("Back to <entity>" there). */
export function workItemPageTarget(
  ticketId: string,
  trail: readonly string[],
  tab?: string,
): EntityTarget {
  return {
    to: routePaths.ticket,
    params: { ticketId },
    search: () => ({ ...(tab === undefined ? {} : { tab }), ...trailSearch(trail) }),
  };
}

export function pageTarget(entityId: string, trail: readonly string[]): EntityTarget {
  return {
    to: routePaths.entity,
    params: { entityId },
    search: () => trailSearch(trail),
  };
}

/**
 * How entity links decide where they lead.
 *
 * - Inside an open drawer (overlay), a link keeps the page underneath and moves the
 *   drawer to the new entity, pushing the current one onto the back stack.
 * - Inside the entity page (/entities/$entityId), a link moves to the other entity's
 *   page, again pushing the current one onto the back stack.
 * - Anywhere else, a link opens the overlay drawer on the current page when an
 *   <EntityDrawerHost /> is mounted, and the entity page otherwise.
 */
function targetFor(
  drawer: DrawerContextValue | null,
  hostMounted: boolean,
  entityId: string,
): EntityTarget {
  if (drawer === null) {
    return hostMounted ? overlayTarget(entityId, []) : pageTarget(entityId, []);
  }
  const trail = pushTrail(drawer.trail, drawer.currentId);
  return drawer.mode === "overlay" ? overlayTarget(entityId, trail) : pageTarget(entityId, trail);
}

/**
 * Work item links (WorkItemLink, useOpenPeek; RD-011) follow the same rule as entity
 * links (`targetFor`): the side peek on the current page when a host is mounted (from an
 * open drawer with the entity pushed onto the trail), the work item's page otherwise and
 * from the entity page.
 */
function workItemTargetFor(
  drawer: DrawerContextValue | null,
  hostMounted: boolean,
  ticketId: string,
): EntityTarget {
  if (!isWorkItemId(ticketId)) return workItemPageTarget(ticketId, []);
  if (drawer === null) {
    return hostMounted ? peekTarget(ticketId, []) : workItemPageTarget(ticketId, []);
  }
  const trail = pushTrail(drawer.trail, drawer.currentId);
  return drawer.mode === "overlay"
    ? peekTarget(ticketId, trail)
    : workItemPageTarget(ticketId, trail);
}

/**
 * The back stack a link that leaves the graph (for example to a request ticket) carries:
 * the current entity pushed onto the trail. The page it leads to then offers
 * "Back to <entity>" (EntityDrawerHost), so the walk incident -> rule -> request can be
 * retraced. Empty outside a drawer or entity page.
 */
export function useTrailFromHere(): string[] {
  const drawer = useContext(DrawerContext);
  return drawer === null ? [] : pushTrail(drawer.trail, drawer.currentId);
}

/** Where a link to `entityId` leads from the place it is rendered. */
export function useEntityTarget(entityId: string): EntityTarget {
  return targetFor(useContext(DrawerContext), useDrawerHostMounted(), entityId);
}

/**
 * Opens the drawer from code, for example from a table row or a graph node:
 * `const openEntity = useOpenEntity(); openEntity("device:laptop-zh-0412")`.
 */
export function useOpenEntity(): (entityId: string) => void {
  const drawer = useContext(DrawerContext);
  const hostMounted = useDrawerHostMounted();
  const navigate = useNavigate();
  return useCallback(
    (entityId: string) => void navigate(targetFor(drawer, hostMounted, entityId)),
    [drawer, hostMounted, navigate],
  );
}

/** Where a link to the work item `ticketId` leads from the place it is rendered. */
export function useWorkItemTarget(ticketId: string): EntityTarget {
  return workItemTargetFor(useContext(DrawerContext), useDrawerHostMounted(), ticketId);
}

/**
 * Opens a work item in the side peek from code, for example from an Approvals card or a
 * palette hit (Shift+Enter): `const openPeek = useOpenPeek(); openPeek("FW-REQ-31402")`.
 * Without a mounted host (or with an id that is not a work item id) it opens the page.
 */
export function useOpenPeek(): (ticketId: string) => void {
  const drawer = useContext(DrawerContext);
  const hostMounted = useDrawerHostMounted();
  const navigate = useNavigate();
  return useCallback(
    (ticketId: string) => void navigate(workItemTargetFor(drawer, hostMounted, ticketId)),
    [drawer, hostMounted, navigate],
  );
}

export interface EntityLinkProps {
  /** `<kind>:<key>`, for example `firewall_rule:fw-zh-01-88`. */
  entityId: string;
  /** The visible label. Without it the link loads and shows the entity's display name. */
  children?: ReactNode;
  className?: string;
  "aria-describedby"?: string;
}

/** Every entity mention in the UI: a real link that opens the entity drawer. */
export function EntityLink({ entityId, children, className, ...rest }: EntityLinkProps) {
  const target = useEntityTarget(entityId);
  const name = useEntityName(entityId, children === undefined);
  return (
    <Link
      {...target}
      {...(className === undefined ? {} : { className })}
      {...(rest["aria-describedby"] === undefined
        ? {}
        : { "aria-describedby": rest["aria-describedby"] })}
      data-entity-id={entityId}
    >
      {children ?? name ?? entityKeyOf(entityId)}
    </Link>
  );
}

export interface WorkItemLinkProps {
  /** For example `FW-REQ-31402`. */
  ticketId: string;
  /** The visible label; the id by default. */
  children?: ReactNode;
  className?: string | undefined;
}

/** A linked work item: a real link that opens the side peek (or the page, see above). */
export function WorkItemLink({ ticketId, children, className }: WorkItemLinkProps) {
  const target = useWorkItemTarget(ticketId);
  return (
    <Link
      {...target}
      {...(className === undefined ? {} : { className })}
      data-work-item-id={ticketId}
    >
      {children ?? ticketId}
    </Link>
  );
}

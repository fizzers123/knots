import { useRouter } from "@tanstack/react-router";
import { useEffect, useSyncExternalStore } from "react";

/** At most this many entries are kept and shown. */
export const RECENT_LIMIT = 5;

export type RecentKind = "ticket" | "entity" | "rule";

export interface RecentItem {
  kind: RecentKind;
  /** The work item id, the entity id or the rule number, exactly as in the path. */
  id: string;
}

const TICKET_ID = /^[A-Z]{2,4}-[A-Z]{3}-\d{4,9}$/;
const ENTITY_ID = /^[a-z][a-z_]*:[^/\s]{1,200}$/;
const RULE_NUMBER = /^\d{1,9}$/;

function decode(segment: string): string | undefined {
  try {
    return decodeURIComponent(segment);
  } catch {
    return undefined;
  }
}

/**
 * What a location opened: a work item page (`/tickets/SEC-INC-48213`), the side peek of a
 * work item (`?peek=FW-REQ-31402`, RD-011), an entity page (`/entities/user:jmeier`) or a
 * rule (`/rules/88`). Anything else (lists, settings, Home) is not an "opened" item.
 */
export function openedItem(pathname: string, search: unknown): RecentItem | undefined {
  const peek =
    typeof search === "object" && search !== null && "peek" in search
      ? (search as { peek: unknown }).peek
      : undefined;
  if (typeof peek === "string" && TICKET_ID.test(peek)) return { kind: "ticket", id: peek };
  const [, first, second, ...rest] = pathname.split("/");
  if (second === undefined || rest.length > 0) return undefined;
  const value = decode(second);
  if (value === undefined) return undefined;
  if (first === "tickets" && TICKET_ID.test(value)) return { kind: "ticket", id: value };
  if (first === "entities" && ENTITY_ID.test(value)) return { kind: "entity", id: value };
  if (first === "rules" && RULE_NUMBER.test(value)) return { kind: "rule", id: value };
  return undefined;
}

/** `item` first, without an earlier copy of it, at most `RECENT_LIMIT` long. */
export function pushRecent(list: readonly RecentItem[], item: RecentItem): RecentItem[] {
  const rest = list.filter((entry) => entry.kind !== item.kind || entry.id !== item.id);
  return [item, ...rest].slice(0, RECENT_LIMIT);
}

interface Store {
  items: readonly RecentItem[];
  listeners: Set<() => void>;
}

type Location = { pathname: string; search: unknown };

/** The part of the router the recorder uses. */
export interface RecordingRouter {
  subscribe: (
    event: "onResolved",
    listener: (event: { toLocation: Location }) => void,
  ) => () => void;
  state: { location: Location };
}

const stores = new WeakMap<object, Store>();

function storeOf(router: object): Store {
  let store = stores.get(router);
  if (store === undefined) {
    store = { items: [], listeners: new Set() };
    stores.set(router, store);
  }
  return store;
}

function record(store: Store, location: Location): void {
  const item = openedItem(location.pathname, location.search);
  if (item === undefined) return;
  const first = store.items[0];
  if (first !== undefined && first.kind === item.kind && first.id === item.id) return;
  store.items = pushRecent(store.items, item);
  for (const listener of store.listeners) listener();
}

const attached = new WeakSet<object>();

/**
 * "Recently opened" on Home (RD-012): the work items, entities and rules the person opened
 * in this tab, the latest first. Ids only, in memory only, like the palette's recent items
 * (RD-010): nothing goes to browser storage (NFR-07), nothing is fetched, and a reload
 * forgets the list. The list holds what the person already opened, so it never shows
 * anything new; each link goes through the same page and checks as before.
 *
 * The router reports every resolved navigation. Home attaches the recorder to the app's
 * router when it first renders, and the recorder stays attached for the router's lifetime
 * (one per router, so tests with their own router never share a list).
 *
 * Starts recording on `router`; a second call for the same router does nothing. It never
 * unsubscribes: the list lives as long as the router (the browser tab).
 */
export function attachRecorder(router: RecordingRouter): void {
  if (attached.has(router)) return;
  attached.add(router);
  const store = storeOf(router);
  record(store, router.state.location);
  router.subscribe("onResolved", (event) => record(store, event.toLocation));
}

/**
 * Starts the recorder on the app's router. Home calls it whenever it renders for a person
 * who opens work items, so the list fills even while its window is hidden.
 */
export function useRecordOpened(): void {
  const router: RecordingRouter = useRouter();
  useEffect(() => attachRecorder(router), [router]);
}

/** The recently opened items of this tab, the latest first. */
export function useRecentlyOpened(): readonly RecentItem[] {
  const router: RecordingRouter = useRouter();
  useEffect(() => attachRecorder(router), [router]);
  const store = storeOf(router);
  return useSyncExternalStore(
    (listener) => {
      store.listeners.add(listener);
      return () => store.listeners.delete(listener);
    },
    () => store.items,
    () => store.items,
  );
}

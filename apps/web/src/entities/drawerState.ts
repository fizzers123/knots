import { schemas } from "@vibesoar/contracts-ts";

/**
 * The drawer lives in the URL, so any link can open it and a reload or a shared link
 * restores it: `?entity=<id>` is the open entity, `?peek=<work item id>` the work item in
 * the side peek (RD-011) and `?entityTrail=[...]` the back stack of entities (oldest
 * first). The drawer shows one of them: opening an entity closes the peek and the other
 * way round. Every value is validated before use; anything else is ignored.
 */
export const ENTITY_SEARCH_PARAM = "entity";
export const TRAIL_SEARCH_PARAM = "entityTrail";
export const PEEK_SEARCH_PARAM = "peek";
/** Older steps fall off the back stack, which keeps URLs short. */
export const MAX_TRAIL = 20;

export type SearchRecord = Record<string, unknown>;

export interface DrawerState {
  entityId: string | undefined;
  trail: string[];
}

const entityIdSchema = schemas.GetEntityParams.shape.entityId;
const ticketIdSchema = schemas.GetTicketParams.shape.ticketId;

/** `<kind>:<key>`, as the contract defines it (for example `device:laptop-zh-0412`). */
export function isEntityId(value: unknown): value is string {
  return typeof value === "string" && entityIdSchema.safeParse(value).success;
}

/** A work item id as the contract's path parameter allows it (for example `FW-REQ-31402`). */
export function isWorkItemId(value: unknown): value is string {
  return typeof value === "string" && ticketIdSchema.safeParse(value).success;
}

export function readTrail(search: SearchRecord): string[] {
  const raw = search[TRAIL_SEARCH_PARAM];
  return Array.isArray(raw) ? raw.filter(isEntityId).slice(-MAX_TRAIL) : [];
}

export function readDrawerState(search: SearchRecord): DrawerState {
  const entity = search[ENTITY_SEARCH_PARAM];
  return { entityId: isEntityId(entity) ? entity : undefined, trail: readTrail(search) };
}

/** What the drawer host shows: an entity, a work item in the side peek, or nothing. */
export type HostState =
  | { kind: "entity"; entityId: string; trail: string[] }
  | { kind: "peek"; ticketId: string; trail: string[] }
  | { kind: "closed"; trail: string[] };

/** An entity wins over a peek if a hand-made URL carries both (links never build that). */
export function readHostState(search: SearchRecord): HostState {
  const { entityId, trail } = readDrawerState(search);
  if (entityId !== undefined) return { kind: "entity", entityId, trail };
  const peek = search[PEEK_SEARCH_PARAM];
  if (isWorkItemId(peek)) return { kind: "peek", ticketId: peek, trail };
  return { kind: "closed", trail };
}

export function pushTrail(trail: readonly string[], current: string): string[] {
  return [...trail, current].slice(-MAX_TRAIL);
}

/** The trail as a search value; an empty trail leaves the parameter out. */
export function trailSearch(trail: readonly string[]): SearchRecord {
  return trail.length === 0 ? {} : { [TRAIL_SEARCH_PARAM]: [...trail] };
}

const DRAWER_KEYS: ReadonlySet<string> = new Set([
  ENTITY_SEARCH_PARAM,
  TRAIL_SEARCH_PARAM,
  PEEK_SEARCH_PARAM,
]);

/** `search` without the drawer: the page's own keys (tab, filters) stay. */
function withoutDrawer(search: SearchRecord): SearchRecord {
  return Object.fromEntries(Object.entries(search).filter(([key]) => !DRAWER_KEYS.has(key)));
}

/**
 * `search` with the drawer set to `entityId` (closed when undefined, which also closes a
 * peek); other keys stay.
 */
export function withDrawer(
  search: SearchRecord,
  entityId: string | undefined,
  trail: readonly string[] = [],
): SearchRecord {
  const next = withoutDrawer(search);
  if (entityId === undefined) return next;
  return { ...next, [ENTITY_SEARCH_PARAM]: entityId, ...trailSearch(trail) };
}

/**
 * `search` with the side peek set to `ticketId` (closed when undefined, which also closes
 * an entity); other keys stay. `trail` is the entity back stack, so a peek opened from
 * the drawer offers "Back to <entity>".
 */
export function withPeek(
  search: SearchRecord,
  ticketId: string | undefined,
  trail: readonly string[] = [],
): SearchRecord {
  const next = withoutDrawer(search);
  if (ticketId === undefined) return next;
  return { ...next, [PEEK_SEARCH_PARAM]: ticketId, ...trailSearch(trail) };
}

/** The key part, used as a label while (or if) no display name is known. */
export function entityKeyOf(entityId: string): string {
  const index = entityId.indexOf(":");
  return index === -1 ? entityId : entityId.slice(index + 1);
}

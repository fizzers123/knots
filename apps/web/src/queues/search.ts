import {
  schemas,
  type Classification,
  type ListQueueTicketsParams,
  type Priority,
  type SlaStatus,
  type SortOrder,
  type TicketSort,
  type TicketStatusFilter,
  type TicketType,
} from "@vibesoar/contracts-ts";

const query = schemas.ListQueueTicketsQueryParams.shape;

/**
 * The list view's filters and sort. They live in the URL (`?type=incident,problem&sort=dueAt`),
 * so a view can be shared, bookmarked and reloaded. Every value is checked against the
 * generated zod schema of `listQueueTickets` (NFR-11); unknown or invalid values are dropped
 * instead of reaching the API. Other params (the entity drawer's `?entity=`) pass through
 * untouched.
 */
export interface ListSearch {
  type: TicketType[];
  state: string[];
  priority: Priority[];
  classification: Classification[];
  /** SLA at a glance (`slaStatus` in the API): breached, at risk, ok. */
  sla: SlaStatus[];
  /** Teams (`assignmentGroupId` in the API). */
  team: string[];
  /** One assignee (`assigneeId` in the API). */
  assignee?: string;
  /** Text search over the ID and the title. */
  q?: string;
  /** Tagged with any of these tags (`tag` in the API). */
  tag: string[];
  /** Tagged with none of these tags (`excludeTag` in the API). */
  excludeTag: string[];
  /**
   * "Show test items": work items tagged `testing` are left out unless this is on
   * (`includeTesting` in the API, LIVE L12). Off by default; in the URL as `testing=show`.
   */
  includeTesting: boolean;
  status: TicketStatusFilter;
  sort?: TicketSort;
  order?: SortOrder;
}

export type SearchRecord = Record<string, unknown>;

/** The API's defaults (TicketQuery): open work items, newest first. */
export const DEFAULT_STATUS: TicketStatusFilter = "open";
export const DEFAULT_SORT: TicketSort = "createdAt";
export const DEFAULT_ORDER: SortOrder = "desc";

/** Bounds from the contract (q: 2 to 200 characters, at most 20 values per filter). */
export const Q_MIN = schemas.listQueueTicketsQueryQMin;
export const Q_MAX = schemas.listQueueTicketsQueryQMax;
const MAX_VALUES = schemas.listQueueTicketsQueryTypeMax;

export const LIST_KEYS = [
  "type",
  "state",
  "priority",
  "classification",
  "sla",
  "team",
  "assignee",
  "q",
  "tag",
  "excludeTag",
  "testing",
  "status",
  "sort",
  "order",
] as const;
export type ListKey = (typeof LIST_KEYS)[number];

const LIST_KEY_SET: ReadonlySet<string> = new Set(LIST_KEYS);

/** The structural part of a zod schema this module needs (no direct zod import). */
interface Checker<T> {
  safeParse(value: unknown): { success: boolean; data?: T };
}

function check<T>(schema: Checker<T>, value: unknown): T | undefined {
  const result = schema.safeParse(value);
  return result.success ? result.data : undefined;
}

/** The router parses `?q=123` as a number; treat every primitive as text. */
function text(value: unknown): string | undefined {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return undefined;
}

/** `a,b` or `["a","b"]`, each value checked, duplicates removed, at most 20. */
function values<T>(raw: unknown, item: Checker<T>): T[] {
  const parts = Array.isArray(raw)
    ? raw.map(text)
    : (text(raw)?.split(",") ?? []).map((part) => part.trim());
  const out: T[] = [];
  for (const part of parts) {
    const value = part === undefined || part === "" ? undefined : check(item, part);
    if (value !== undefined && !out.includes(value) && out.length < MAX_VALUES) out.push(value);
  }
  return out;
}

function single<T>(raw: unknown, schema: Checker<T>): T | undefined {
  const value = text(raw)?.trim();
  return value === undefined || value === "" ? undefined : check(schema, value);
}

/** The system tag of test items (`TESTING_TAG`); only the switch shows them. */
export const TESTING_TAG = "testing";

/**
 * The tag filters as the API accepts them: `testing` only with the switch on (422
 * otherwise), never in "none of" (the switch is the way to hide test items), and a tag
 * in both lists counts as "any of" (the API refuses the same tag in both).
 */
function tagFilters(raw: SearchRecord, includeTesting: boolean) {
  const tag = values(raw.tag, query.tag.unwrap().element).filter(
    (id) => includeTesting || id !== TESTING_TAG,
  );
  const excludeTag = values(raw.excludeTag, query.excludeTag.unwrap().element).filter(
    (id) => id !== TESTING_TAG && !tag.includes(id),
  );
  return { tag, excludeTag };
}

/** Reads the list view from URL search params; anything invalid is left out. */
export function parseListSearch(raw: SearchRecord): ListSearch {
  const includeTesting = text(raw.testing) === "show";
  const search: ListSearch = {
    ...tagFilters(raw, includeTesting),
    includeTesting,
    type: values(raw.type, query.type.unwrap().element),
    state: values(raw.state, query.state.unwrap().element),
    priority: values(raw.priority, query.priority.unwrap().element),
    classification: values(raw.classification, query.classification.unwrap().element),
    sla: values(raw.sla, query.slaStatus.unwrap().element),
    team: values(raw.team, query.assignmentGroupId.unwrap().element),
    status: single(raw.status, query.status) ?? DEFAULT_STATUS,
  };
  const assignee = single(raw.assignee, query.assigneeId);
  if (assignee !== undefined) search.assignee = assignee;
  const q = text(raw.q)?.trim();
  if (q !== undefined && q.length >= Q_MIN) search.q = q.slice(0, Q_MAX);
  const sort = single(raw.sort, query.sort);
  if (sort !== undefined) search.sort = sort;
  const order = single(raw.order, query.order);
  if (order !== undefined) search.order = order;
  return search;
}

export function effectiveSort(search: ListSearch): { sort: TicketSort; order: SortOrder } {
  return { sort: search.sort ?? DEFAULT_SORT, order: search.order ?? DEFAULT_ORDER };
}

/** URL form: defaults left out, lists comma separated, so the plain path stays clean. */
export function toUrlSearch(search: ListSearch): Partial<Record<ListKey, string>> {
  const out: Partial<Record<ListKey, string>> = {};
  for (const key of [
    "type",
    "state",
    "priority",
    "classification",
    "sla",
    "team",
    "tag",
    "excludeTag",
  ] as const) {
    if (search[key].length > 0) out[key] = search[key].join(",");
  }
  if (search.includeTesting) out.testing = "show";
  if (search.assignee !== undefined) out.assignee = search.assignee;
  if (search.q !== undefined) out.q = search.q;
  if (search.status !== DEFAULT_STATUS) out.status = search.status;
  const { sort, order } = effectiveSort(search);
  if (sort !== DEFAULT_SORT || order !== DEFAULT_ORDER) {
    out.sort = sort;
    out.order = order;
  }
  return out;
}

/** Params that are not part of the list view, kept as they are. */
export function otherParams(search: SearchRecord): SearchRecord {
  return Object.fromEntries(Object.entries(search).filter(([key]) => !LIST_KEY_SET.has(key)));
}

/** The route's `validateSearch`: normalises the list params and keeps all others. */
export function validateQueueSearch(search: SearchRecord): SearchRecord {
  return { ...otherParams(search), ...toUrlSearch(parseListSearch(search)) };
}

/** True when any filter narrows the list (status and sort are not filters). */
export function hasFilters(search: ListSearch): boolean {
  return (
    search.type.length > 0 ||
    search.state.length > 0 ||
    search.priority.length > 0 ||
    search.classification.length > 0 ||
    search.sla.length > 0 ||
    search.team.length > 0 ||
    search.assignee !== undefined ||
    search.q !== undefined ||
    search.tag.length > 0 ||
    search.excludeTag.length > 0
  );
}

/**
 * The view without its filters. The status and the sort are not filters, and neither is
 * showing test items: a view setting that "Clear filters" keeps.
 */
export function clearFilters(search: ListSearch): ListSearch {
  const cleared: ListSearch = {
    type: [],
    state: [],
    priority: [],
    classification: [],
    sla: [],
    team: [],
    tag: [],
    excludeTag: [],
    includeTesting: search.includeTesting,
    status: search.status,
  };
  if (search.sort !== undefined) cleared.sort = search.sort;
  if (search.order !== undefined) cleared.order = search.order;
  return cleared;
}

/** The API query of a list view, without paging. Empty filters are left out. */
export function toQueryParams(search: ListSearch): ListQueueTicketsParams {
  const params: ListQueueTicketsParams = { status: search.status, ...effectiveSort(search) };
  if (search.type.length > 0) params.type = search.type;
  if (search.state.length > 0) params.state = search.state;
  if (search.priority.length > 0) params.priority = search.priority;
  if (search.classification.length > 0) params.classification = search.classification;
  if (search.sla.length > 0) params.slaStatus = search.sla;
  if (search.team.length > 0) params.assignmentGroupId = search.team;
  if (search.assignee !== undefined) params.assigneeId = search.assignee;
  if (search.q !== undefined) params.q = search.q;
  if (search.tag.length > 0) params.tag = search.tag;
  if (search.excludeTag.length > 0) params.excludeTag = search.excludeTag;
  if (search.includeTesting) params.includeTesting = true;
  return params;
}

/** An empty list view (open work items, default sort): the base of every preset. */
export function emptySearch(): ListSearch {
  return {
    type: [],
    state: [],
    priority: [],
    classification: [],
    sla: [],
    team: [],
    tag: [],
    excludeTag: [],
    includeTesting: false,
    status: "open",
  };
}

/**
 * The URL search of a list view, for links into a queue from elsewhere (the home page's
 * SLA tiles): `queueViewSearch({ sla: ["breached"], sort: "slaDueAt", order: "asc" })`.
 */
export function queueViewSearch(view: Partial<ListSearch>): Partial<Record<ListKey, string>> {
  return toUrlSearch({ ...emptySearch(), ...view });
}

import { queryOptions } from "@tanstack/react-query";
import {
  listTicketStubs,
  schemas,
  type ListQueueTicketsParams,
  type ListTicketStubsParams,
} from "@vibesoar/contracts-ts";

import { callInsider } from "./api";

export const STUB_PAGE_SIZE = 50;

/** The filters `listTicketStubs` matches (AN-023); any other filter answers an empty page. */
const STUB_FILTERS = ["status", "state", "createdFrom", "createdTo", "cursor"] as const;
const STUB_SORTS = new Set(["createdAt", "state"]);

/**
 * The stub query for a list's query, or `undefined` when the list cannot show a stub: its
 * type filter leaves out `insider_case`, or it filters or sorts by something a stub does
 * not carry (the API would answer an empty page anyway).
 */
export function stubQueryFor(params: ListQueueTicketsParams): ListTicketStubsParams | undefined {
  const types = params.type ?? [];
  if (types.length > 0 && !types.includes("insider_case")) return undefined;
  const narrowing = Object.entries(params).filter(
    ([key, value]) =>
      !(STUB_FILTERS as readonly string[]).includes(key) &&
      !["type", "sort", "order", "limit"].includes(key) &&
      value !== undefined &&
      !(Array.isArray(value) && value.length === 0),
  );
  if (narrowing.length > 0) return undefined;
  const query: ListTicketStubsParams = { type: ["insider_case"], limit: STUB_PAGE_SIZE };
  if (params.status !== undefined) query.status = params.status;
  if (params.state !== undefined) query.state = params.state;
  if (params.createdFrom !== undefined) query.createdFrom = params.createdFrom;
  if (params.createdTo !== undefined) query.createdTo = params.createdTo;
  if (params.cursor !== undefined) query.cursor = params.cursor;
  if (params.sort !== undefined && STUB_SORTS.has(params.sort)) {
    query.sort = params.sort;
    if (params.order !== undefined) query.order = params.order;
  }
  return query;
}

/**
 * The stub rows of insider cases in the lists (AN-025 with AN-023, ADR 0029 IR3). The work
 * item lists never carry an `insider_case`; `GET /ticket-stubs` (`listTicketStubs`, AN-023)
 * answers the stubs the caller may see for the list's own query: id, type, state, team,
 * created and review dates, the fixed title. Nothing else of a case reaches a row.
 *
 * The answer is validated with the generated `ListTicketStubsResponse` schema (NFR-11).
 */
export function ticketStubsQueryOptions(query: ListTicketStubsParams) {
  return queryOptions({
    queryKey: ["ticket-stubs", query] as const,
    queryFn: ({ signal }) =>
      callInsider(listTicketStubs(query, { signal }), schemas.ListTicketStubsResponse),
  });
}

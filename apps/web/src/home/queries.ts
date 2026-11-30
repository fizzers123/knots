import { queryOptions, type QueryClient } from "@tanstack/react-query";
import {
  getMe,
  getSourceStats,
  listMyRequests,
  listQueueTickets,
  listShiftHandovers,
  schemas,
} from "@vibesoar/contracts-ts";

import { callApi } from "../shell/api";

export type Session = ReturnType<typeof schemas.GetMeResponse.parse>;
export type QueueTicket = ReturnType<
  typeof schemas.ListQueueTicketsResponse.parse
>["items"][number];
export type ShiftHandover = ReturnType<
  typeof schemas.ListShiftHandoversResponse.parse
>["items"][number];
export type MyRequest = ReturnType<typeof schemas.ListMyRequestsResponse.parse>["items"][number];
export type SourceStats = ReturnType<typeof schemas.GetSourceStatsResponse.parse>;

/** The personal queue "Assigned to me" (`MINE` in the queues API). */
export const ASSIGNED_QUEUE_ID = "mine";
/** The home page counts at most this many assigned work items (one page). */
export const HOME_TICKET_LIMIT = 200;
export const HOME_REQUEST_LIMIT = 5;

/**
 * Query options of the menu and the home page. Every response is validated with the
 * generated zod schema through callApi (NFR-11).
 *
 * Same cache entry as the other features' `["me"]` query.
 */
export const meQueryOptions = queryOptions({
  queryKey: ["me"],
  queryFn: ({ signal }) => callApi(getMe({ signal }), schemas.GetMeResponse),
  staleTime: 60_000,
});

/**
 * A role change (LV-041: activation, deactivation, expiry) answers with the new session.
 * It replaces the `["me"]` entry, so the menu and the top bar re-render at once, and every
 * other query is marked stale and the ones on screen refetch: queues, counts and the open
 * view then show what the new roles may see, without a reload.
 */
export async function applySession(queryClient: QueryClient, session: Session): Promise<void> {
  queryClient.setQueryData(meQueryOptions.queryKey, session);
  await refreshForRoles(queryClient);
}

/** Refetch everything but the session itself (the menu's queues, the open page, counts). */
export async function refreshForRoles(queryClient: QueryClient): Promise<void> {
  await queryClient.invalidateQueries({ predicate: (query) => query.queryKey[0] !== "me" });
}

/** The home page lists this many of the caller's work items, the next SLA deadline first. */
export const HOME_TOP_LIMIT = 5;

/**
 * The caller's open assigned work items, the next open SLA deadline first (nulls last), so
 * the first five are "what is due next". Under `["queues", …]`, so refreshing the queues
 * refreshes the home counts too.
 */
export const assignedTicketsQueryOptions = queryOptions({
  queryKey: ["queues", ASSIGNED_QUEUE_ID, "home"],
  queryFn: ({ signal }) =>
    callApi(
      listQueueTickets(
        ASSIGNED_QUEUE_ID,
        { limit: HOME_TICKET_LIMIT, sort: "slaDueAt", order: "asc" },
        { signal },
      ),
      schemas.ListQueueTicketsResponse,
    ),
});

/**
 * The next work items of one of the caller's team queues for My queue's quick view, the
 * next SLA deadline first: the same list the sidebar's team link opens, one page of it.
 */
export function teamTicketsQueryOptions(queueId: string) {
  return queryOptions({
    queryKey: ["queues", queueId, "home"],
    queryFn: ({ signal }) =>
      callApi(
        listQueueTickets(
          queueId,
          { limit: HOME_TOP_LIMIT, sort: "slaDueAt", order: "asc" },
          { signal },
        ),
        schemas.ListQueueTicketsResponse,
      ),
  });
}

export const latestHandoverQueryOptions = queryOptions({
  queryKey: ["shift-handovers", "latest"],
  queryFn: ({ signal }) =>
    callApi(listShiftHandovers({ limit: 1 }, { signal }), schemas.ListShiftHandoversResponse),
});

export const myRequestsQueryOptions = queryOptions({
  queryKey: ["portal", "requests", "home"],
  queryFn: ({ signal }) =>
    callApi(
      listMyRequests({ status: "all", limit: HOME_REQUEST_LIMIT }, { signal }),
      schemas.ListMyRequestsResponse,
    ),
});

export const sourceHealthQueryOptions = queryOptions({
  queryKey: ["sources", "stats", "home"],
  queryFn: ({ signal }) =>
    callApi(getSourceStats({ bucket: "hour" }, { signal }), schemas.GetSourceStatsResponse),
});

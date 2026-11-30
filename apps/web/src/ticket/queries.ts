import { queryOptions } from "@tanstack/react-query";
import {
  getMe,
  getTicket,
  getTicketContext,
  listActions,
  listAssignmentGroups,
  listChildTickets,
  listConnectors,
  listUsers,
  listWorkflows,
  schemas,
} from "@vibesoar/contracts-ts";

import { callApi } from "../shell/api";
import type { ContextSection } from "./types";

/** While a section is pending, the context is polled so the page fills progressively. */
export const CONTEXT_POLL_MS = 3_000;

/**
 * Query options of the ticket view. Every per-ticket key starts with ["ticket", id],
 * so `invalidateQueries({ queryKey: ticketKey(id) })` refreshes the whole page (other
 * features plugged into the page may use the same prefix for their own queries).
 * Reporting obligations and regimes come from the compliance feature, to share its cache.
 */
export function ticketKey(ticketId: string) {
  return ["ticket", ticketId] as const;
}

export function ticketQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: ticketKey(ticketId),
    queryFn: ({ signal }) => callApi(getTicket(ticketId, { signal }), schemas.GetTicketResponse),
  });
}

export function ticketContextQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: [...ticketKey(ticketId), "context"] as const,
    queryFn: ({ signal }) =>
      callApi(getTicketContext(ticketId, { signal }), schemas.GetTicketContextResponse),
    refetchInterval: (query) => {
      const sections: readonly ContextSection[] | undefined = query.state.data;
      return sections?.some((s) => s.status === "pending") === true ? CONTEXT_POLL_MS : false;
    },
  });
}

export function childTicketsQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: [...ticketKey(ticketId), "children"] as const,
    queryFn: ({ signal }) =>
      callApi(listChildTickets(ticketId, { signal }), schemas.ListChildTicketsResponse),
  });
}

export const workflowsQueryOptions = queryOptions({
  queryKey: ["workflows"],
  queryFn: ({ signal }) => callApi(listWorkflows({ signal }), schemas.ListWorkflowsResponse),
  staleTime: 5 * 60_000,
});

export const connectorsQueryOptions = queryOptions({
  queryKey: ["connectors"],
  queryFn: ({ signal }) => callApi(listConnectors({ signal }), schemas.ListConnectorsResponse),
});

export const assignmentGroupsQueryOptions = queryOptions({
  queryKey: ["assignment-groups"],
  queryFn: ({ signal }) =>
    callApi(listAssignmentGroups({ signal }), schemas.ListAssignmentGroupsResponse),
  staleTime: 5 * 60_000,
});

export const actionsQueryOptions = queryOptions({
  queryKey: ["actions"],
  queryFn: ({ signal }) => callApi(listActions({ signal }), schemas.ListActionsResponse),
  staleTime: 5 * 60_000,
});

export const meQueryOptions = queryOptions({
  queryKey: ["me"],
  queryFn: ({ signal }) => callApi(getMe({ signal }), schemas.GetMeResponse),
});

/** The people of a team by name (staff only), to show display names instead of logins. */
export function teamMembersQueryOptions(groupId: string) {
  return queryOptions({
    queryKey: ["users", "team", groupId] as const,
    queryFn: ({ signal }) =>
      callApi(listUsers({ groupId, limit: 200 }, { signal }), schemas.ListUsersResponse),
    staleTime: 5 * 60_000,
  });
}

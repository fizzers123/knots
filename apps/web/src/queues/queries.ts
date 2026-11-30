import { infiniteQueryOptions, queryOptions } from "@tanstack/react-query";
import {
  assignTicket,
  decideTicket,
  getMe,
  listAssignmentGroups,
  listQueueTickets,
  listWorkflows,
  schemas,
  type ApprovalDecision,
  type ListQueueTicketsParams,
} from "@vibesoar/contracts-ts";

import { callApi } from "../shell/api";

/**
 * A work item of a queue view. Every response of the queue views' queries and mutations is
 * validated with the generated zod schema through callApi (NFR-11).
 */
export type Ticket = ReturnType<typeof schemas.ListQueueTicketsResponse.parse>["items"][number];
export type Session = ReturnType<typeof schemas.GetMeResponse.parse>;
export type User = Session["user"];
export type Team = ReturnType<typeof schemas.ListAssignmentGroupsResponse.parse>[number];
export type Workflow = ReturnType<typeof schemas.ListWorkflowsResponse.parse>[number];

export const QUEUE_PAGE_SIZE = 50;

/**
 * `["queues", …]` so invalidating the shell's `["queues"]` also refreshes every list.
 * The filters and sort are part of the key: each view pages with its own cursor.
 */
export function queueTicketsKey(queueId: string, params: ListQueueTicketsParams = {}) {
  return ["queues", queueId, "tickets", params] as const;
}

export const meQueryOptions = queryOptions({
  queryKey: ["me"],
  queryFn: ({ signal }) => callApi(getMe({ signal }), schemas.GetMeResponse),
  staleTime: 60_000,
});

/** Teams (assignment groups) for names and the team and assignee filters. */
export const teamsQueryOptions = queryOptions({
  queryKey: ["assignment-groups"],
  queryFn: ({ signal }) =>
    callApi(listAssignmentGroups({ signal }), schemas.ListAssignmentGroupsResponse),
  staleTime: 5 * 60_000,
});

/**
 * Active people by name for the assignee filter and column: the shell's shared directory
 * (`src/shell/people.ts`, `useDisplayName`).
 */
export { directoryQueryOptions as peopleQueryOptions } from "../shell/people";

/** Workflows for the state filter. */
export const workflowsQueryOptions = queryOptions({
  queryKey: ["workflows"],
  queryFn: ({ signal }) => callApi(listWorkflows({ signal }), schemas.ListWorkflowsResponse),
  staleTime: 5 * 60_000,
});

export function queueTicketsQueryOptions(queueId: string, params: ListQueueTicketsParams = {}) {
  return infiniteQueryOptions({
    queryKey: queueTicketsKey(queueId, params),
    queryFn: ({ pageParam, signal }) =>
      callApi(
        listQueueTickets(
          queueId,
          pageParam === null
            ? { ...params, limit: QUEUE_PAGE_SIZE }
            : { ...params, limit: QUEUE_PAGE_SIZE, cursor: pageParam },
          { signal },
        ),
        schemas.ListQueueTicketsResponse,
      ),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextCursor ?? undefined,
  });
}

/** True when `queueId` matches the contract's slug pattern for `queueId`. */
export function isQueueId(queueId: string): boolean {
  return schemas.ListQueueTicketsParams.safeParse({ queueId }).success;
}

export function assignToUser(ticketId: string, userId: string): Promise<Ticket> {
  return callApi(assignTicket(ticketId, { assigneeId: userId }), schemas.AssignTicketResponse);
}

export function decide(
  ticketId: string,
  decision: ApprovalDecision,
  noteMd: string,
): Promise<Ticket> {
  return callApi(decideTicket(ticketId, { decision, noteMd }), schemas.DecideTicketResponse);
}

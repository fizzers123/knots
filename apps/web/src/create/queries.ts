import { queryOptions } from "@tanstack/react-query";
import {
  createTicket,
  listAssignmentGroups,
  listServices,
  schemas,
  type TicketCreate,
} from "@vibesoar/contracts-ts";

import { callApi } from "../shell/api";

export type Team = ReturnType<typeof schemas.ListAssignmentGroupsResponse.parse>[number];
export type Service = ReturnType<typeof schemas.ListServicesResponse.parse>["items"][number];
export type CreatedTicket = ReturnType<typeof schemas.CreateTicketResponse.parse>;

/** One page of services is enough for the picker (the contract allows up to 200). */
export const SERVICE_LIMIT = 200;

/**
 * Queries and the mutation of the creation forms, validated with the generated zod
 * schemas through callApi (NFR-11).
 */
export const teamsQueryOptions = queryOptions({
  queryKey: ["assignment-groups"],
  queryFn: ({ signal }) =>
    callApi(listAssignmentGroups({ signal }), schemas.ListAssignmentGroupsResponse),
  staleTime: 5 * 60_000,
});

export const servicesQueryOptions = queryOptions({
  queryKey: ["inventory", "services", "picker"],
  queryFn: ({ signal }) =>
    callApi(listServices({ limit: SERVICE_LIMIT }, { signal }), schemas.ListServicesResponse),
  staleTime: 5 * 60_000,
});

export function postTicket(body: TicketCreate): Promise<CreatedTicket> {
  return callApi(createTicket(body), schemas.CreateTicketResponse);
}

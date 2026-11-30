import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  getFindingDetails,
  schemas,
  updateFindingDetails,
  type FindingDetailsUpdate,
} from "@vibesoar/contracts-ts";

import { activityQueryKey } from "../activity";
import { ticketKey } from "../ticket/queries";
import { callApiDetailed } from "./sharedApi";

/**
 * Finding details (KN-016 `getFindingDetails`, `updateFindingDetails`). The query key
 * sits under the ticket page's prefix ["ticket", id], so the page's own mutations
 * (state changes) refresh it as well.
 */
export type FindingDetails = ReturnType<typeof schemas.GetFindingDetailsResponse.parse>;

export function findingQueryKey(ticketId: string) {
  return [...ticketKey(ticketId), "finding"] as const;
}

export function findingQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: findingQueryKey(ticketId),
    queryFn: ({ signal }) =>
      callApiDetailed(getFindingDetails(ticketId, { signal }), schemas.GetFindingDetailsResponse),
  });
}

/**
 * Saving refreshes the ticket and its activity: the due date is also the ticket's dueAt,
 * and the update writes a system note.
 */
export function useUpdateFinding(ticketId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (patch: FindingDetailsUpdate) =>
      callApiDetailed(updateFindingDetails(ticketId, patch), schemas.UpdateFindingDetailsResponse),
    onSuccess: async (details) => {
      queryClient.setQueryData(findingQueryKey(ticketId), details);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ticketKey(ticketId), exact: true }),
        queryClient.invalidateQueries({ queryKey: activityQueryKey(ticketId) }),
      ]);
    },
  });
}

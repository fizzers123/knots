import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  getExceptionDetails,
  schemas,
  updateExceptionDetails,
  type ExceptionDetailsUpdate,
} from "@vibesoar/contracts-ts";

import { activityQueryKey } from "../activity";
import { callApiDetailed } from "../findings/sharedApi";
import { ticketKey } from "../ticket/queries";

export type ExceptionDetails = ReturnType<typeof schemas.GetExceptionDetailsResponse.parse>;

/**
 * Exception details (KN-016 `getExceptionDetails`, `updateExceptionDetails`), keyed
 * under the ticket page's prefix ["ticket", id].
 */
export function exceptionQueryKey(ticketId: string) {
  return [...ticketKey(ticketId), "exception"] as const;
}

export function exceptionQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: exceptionQueryKey(ticketId),
    queryFn: ({ signal }) =>
      callApiDetailed(
        getExceptionDetails(ticketId, { signal }),
        schemas.GetExceptionDetailsResponse,
      ),
  });
}

/**
 * Saving refreshes the ticket and its activity: the expiry is also the ticket's dueAt, and
 * the update writes a system note. A failure refreshes the ticket too: a 409 means the
 * exception may have been approved or closed meanwhile.
 */
export function useUpdateException(ticketId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (patch: ExceptionDetailsUpdate) =>
      callApiDetailed(
        updateExceptionDetails(ticketId, patch),
        schemas.UpdateExceptionDetailsResponse,
      ),
    onSuccess: async (details) => {
      queryClient.setQueryData(exceptionQueryKey(ticketId), details);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ticketKey(ticketId), exact: true }),
        queryClient.invalidateQueries({ queryKey: activityQueryKey(ticketId) }),
      ]);
    },
    onError: async () => {
      await queryClient.invalidateQueries({ queryKey: ticketKey(ticketId), exact: true });
    },
  });
}

/** The latest expiry KNOTS accepts: 12 months after approval, else after the request. */
export function maxExpiry(anchorIso: string): string {
  const date = new Date(anchorIso);
  date.setUTCMonth(date.getUTCMonth() + 12);
  return date.toISOString();
}

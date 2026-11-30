import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  checkAdvisoryApplicability,
  createAdvisoryChildren,
  getAdvisoryApplicability,
  schemas,
  type AdvisoryChildrenCreate,
} from "@vibesoar/contracts-ts";

import { activityQueryKey } from "../activity";
import { callApiDetailed } from "../findings/sharedApi";
import { ticketKey } from "../ticket/queries";

export type Applicability = ReturnType<typeof schemas.GetAdvisoryApplicabilityResponse.parse>;
export type ChildTicket = ReturnType<typeof schemas.CreateAdvisoryChildrenResponseItem.parse>;

/**
 * Advisory applicability and children (KN-016 `getAdvisoryApplicability`,
 * `checkAdvisoryApplicability`, `createAdvisoryChildren`), keyed under ["ticket", id].
 */
export function applicabilityQueryKey(ticketId: string) {
  return [...ticketKey(ticketId), "applicability"] as const;
}

export function applicabilityQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: applicabilityQueryKey(ticketId),
    queryFn: ({ signal }) =>
      callApiDetailed(
        getAdvisoryApplicability(ticketId, { signal }),
        schemas.GetAdvisoryApplicabilityResponse,
      ),
  });
}

export function useCheckApplicability(ticketId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () =>
      callApiDetailed(
        checkAdvisoryApplicability(ticketId),
        schemas.CheckAdvisoryApplicabilityResponse,
      ),
    onSuccess: async (result) => {
      queryClient.setQueryData(applicabilityQueryKey(ticketId), result);
      await queryClient.invalidateQueries({ queryKey: activityQueryKey(ticketId) });
    },
  });
}

export function useCreateChildren(ticketId: string) {
  const queryClient = useQueryClient();
  const refresh = () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: ticketKey(ticketId) }),
      queryClient.invalidateQueries({ queryKey: activityQueryKey(ticketId) }),
    ]);
  return useMutation({
    mutationFn: (body: AdvisoryChildrenCreate) =>
      callApiDetailed(
        createAdvisoryChildren(ticketId, body),
        schemas.CreateAdvisoryChildrenResponse,
      ),
    onSuccess: refresh,
    onError: refresh,
  });
}

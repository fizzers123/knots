import { infiniteQueryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  acknowledgeShiftHandover,
  createShiftHandover,
  listShiftHandovers,
  schemas,
  type ShiftHandoverCreate,
} from "@vibesoar/contracts-ts";

import { callApiDetailed } from "../findings/sharedApi";

export type ShiftHandover = ReturnType<typeof schemas.CreateShiftHandoverResponse.parse>;
type HandoverPage = ReturnType<typeof schemas.ListShiftHandoversResponse.parse>;

export const HANDOVER_PAGE_SIZE = 20;

/** The first page has no cursor: leave the parameter out (it is never null). */
function cursorOf(pageParam: string | null): { cursor?: string } {
  return pageParam === null ? {} : { cursor: pageParam };
}

/** Prefix of every handover list query; invalidate it after a write. */
export const handoversQueryKey = ["shift-handovers"] as const;

/**
 * Shift handovers (KN-016 `listShiftHandovers`, `createShiftHandover`,
 * `acknowledgeShiftHandover`). Every body is validated with the generated zod schema.
 */
export function handoversQueryOptions(team: string) {
  return infiniteQueryOptions({
    queryKey: [...handoversQueryKey, team] as const,
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) =>
      callApiDetailed(
        listShiftHandovers({ team, limit: HANDOVER_PAGE_SIZE, ...cursorOf(pageParam) }, { signal }),
        schemas.ListShiftHandoversResponse,
      ),
    getNextPageParam: (page: HandoverPage) => page.nextCursor ?? undefined,
  });
}

export function useCreateHandover() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (body: ShiftHandoverCreate) =>
      callApiDetailed(createShiftHandover(body), schemas.CreateShiftHandoverResponse),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: handoversQueryKey }),
  });
}

/** A failure refreshes the list too: after `409 already_acknowledged` it shows who did. */
export function useAcknowledgeHandover() {
  const queryClient = useQueryClient();
  const refresh = () => queryClient.invalidateQueries({ queryKey: handoversQueryKey });
  return useMutation({
    mutationFn: (handoverId: string) =>
      callApiDetailed(
        acknowledgeShiftHandover(handoverId),
        schemas.AcknowledgeShiftHandoverResponse,
      ),
    onSuccess: refresh,
    onError: refresh,
  });
}

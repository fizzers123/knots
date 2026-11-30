import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  getCtiInstances,
  getEntity,
  listActionRuns,
  previewSighting,
  requestSighting,
  schemas,
  type SightingPreviewRequest,
  type SightingRequest,
} from "@vibesoar/contracts-ts";

import { activityQueryKey } from "../activity";
import { callApi } from "../shell/api";

export type CtiInstance = ReturnType<typeof schemas.GetCtiInstancesResponse.parse>[number];
export type CtiCollection = NonNullable<CtiInstance["collections"]>[number];
export type SightingPreview = ReturnType<typeof schemas.PreviewSightingResponse.parse>;
export type SightingRun = ReturnType<typeof schemas.RequestSightingResponse.parse>;
export type CtiEntity = ReturnType<typeof schemas.GetEntityResponse.parse>;

/**
 * Query options and calls of the CTI pages (AN-036). Every response is validated with the
 * generated zod schema through `callApi`; every request body with the generated body
 * schema before it is sent (NFR-11).
 */
export const ctiKeys = {
  instances: ["cti", "instances"] as const,
  entity: (entityId: string) => ["cti", "entity", entityId] as const,
  /** The same key as the actions feature's run list, so both refresh together. */
  runs: (ticketId: string) => ["tickets", ticketId, "action-runs"] as const,
};

export const ctiInstancesQueryOptions = queryOptions({
  queryKey: ctiKeys.instances,
  queryFn: ({ signal }) => callApi(getCtiInstances({ signal }), schemas.GetCtiInstancesResponse),
});

/** The generated client puts the id into the path as is: encode all but the `kind:`. */
function entityPathId(entityId: string): string {
  return encodeURIComponent(entityId).replace(/%3A/gi, ":");
}

/**
 * An entity the reader may not see, or one that does not exist, is simply not a
 * candidate: no retry storm over 404s.
 */
export function ctiEntityQueryOptions(entityId: string) {
  return queryOptions({
    queryKey: ctiKeys.entity(entityId),
    queryFn: ({ signal }) =>
      callApi(getEntity(entityPathId(entityId), { signal }), schemas.GetEntityResponse),
    retry: false,
    staleTime: 60_000,
  });
}

export function sightingRunsQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: ctiKeys.runs(ticketId),
    queryFn: ({ signal }) =>
      callApi(listActionRuns(ticketId, { signal }), schemas.ListActionRunsResponse),
  });
}

export function usePreviewSighting(ticketId: string) {
  return useMutation({
    mutationFn: (body: SightingPreviewRequest) =>
      callApi(
        previewSighting(ticketId, schemas.PreviewSightingBody.parse(body)),
        schemas.PreviewSightingResponse,
      ),
  });
}

export function useRequestSighting(ticketId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (body: SightingRequest) =>
      callApi(
        requestSighting(ticketId, schemas.RequestSightingBody.parse(body)),
        schemas.RequestSightingResponse,
      ),
    onSettled: () =>
      Promise.all([
        queryClient.invalidateQueries({ queryKey: ctiKeys.runs(ticketId) }),
        queryClient.invalidateQueries({ queryKey: activityQueryKey(ticketId) }),
      ]),
  });
}

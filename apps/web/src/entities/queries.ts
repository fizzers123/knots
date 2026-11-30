import { queryOptions, useQuery } from "@tanstack/react-query";
import {
  getEntity,
  getEntityNeighbourhood,
  getEntityProvenance,
  listActions,
  listAssignmentGroups,
  listConnectors,
  schemas,
} from "@vibesoar/contracts-ts";

import { callApi } from "../shell/api";

export type Entity = ReturnType<typeof schemas.GetEntityResponse.parse>;
export type Neighbourhood = ReturnType<typeof schemas.GetEntityNeighbourhoodResponse.parse>;
export type Edge = Neighbourhood["edges"][number];
export type Provenance = ReturnType<typeof schemas.GetEntityProvenanceResponse.parse>;
export type Approval = NonNullable<Provenance["approvals"]>[number];
export type ActionDefinition = ReturnType<typeof schemas.ListActionsResponse.parse>[number];

/**
 * The generated client puts the id into the path as is. The contract allows any
 * non-space, non-slash key, so `?`, `#` or `%` would break the URL: encode everything
 * except the readable `kind:` separator.
 */
export function entityPathId(entityId: string): string {
  return encodeURIComponent(entityId).replace(/%3A/gi, ":");
}

/**
 * Query options for the entity drawer. Every response is validated by callApi with the
 * generated zod schema (NFR-11).
 */
export function entityQueryOptions(entityId: string) {
  return queryOptions({
    queryKey: ["entities", "entity", entityId],
    queryFn: ({ signal }) =>
      callApi(getEntity(entityPathId(entityId), { signal }), schemas.GetEntityResponse),
  });
}

export function neighbourhoodQueryOptions(entityId: string) {
  return queryOptions({
    queryKey: ["entities", "neighbourhood", entityId],
    queryFn: ({ signal }) =>
      callApi(
        getEntityNeighbourhood(entityPathId(entityId), { depth: 1 }, { signal }),
        schemas.GetEntityNeighbourhoodResponse,
      ),
  });
}

export function provenanceQueryOptions(entityId: string) {
  return queryOptions({
    queryKey: ["entities", "provenance", entityId],
    queryFn: ({ signal }) =>
      callApi(
        getEntityProvenance(entityPathId(entityId), { signal }),
        schemas.GetEntityProvenanceResponse,
      ),
  });
}

export const actionsQueryOptions = queryOptions({
  queryKey: ["entities", "actions"],
  queryFn: ({ signal }) => callApi(listActions({ signal }), schemas.ListActionsResponse),
  staleTime: 5 * 60_000,
});

export const assignmentGroupsQueryOptions = queryOptions({
  queryKey: ["entities", "assignment-groups"],
  queryFn: ({ signal }) =>
    callApi(listAssignmentGroups({ signal }), schemas.ListAssignmentGroupsResponse),
  staleTime: 5 * 60_000,
});

export const connectorsQueryOptions = queryOptions({
  queryKey: ["entities", "connectors"],
  queryFn: ({ signal }) => callApi(listConnectors({ signal }), schemas.ListConnectorsResponse),
  staleTime: 5 * 60_000,
});

/**
 * The display name of an entity, or undefined while loading, on error, or when the
 * API answers with a different entity. Pass `enabled: false` to skip the request.
 */
export function useEntityName(entityId: string, enabled = true): string | undefined {
  const { data } = useQuery({ ...entityQueryOptions(entityId), enabled });
  return data !== undefined && data.id === entityId ? data.displayName : undefined;
}

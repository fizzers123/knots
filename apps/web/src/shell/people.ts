import { queryOptions, useQuery } from "@tanstack/react-query";
import { getMe, listUsers, schemas } from "@vibesoar/contracts-ts";
import { useCallback, useMemo } from "react";

import { callApi } from "./api";

export type DirectoryPage = ReturnType<typeof schemas.ListUsersResponse.parse>;

/** One page of 200 is the whole demo directory; unknown IDs are shown as they are. */
export const DIRECTORY_LIMIT = 200;

/** Active people by name. `["users", "directory"]` is shared with every feature. */
export const directoryQueryOptions = queryOptions({
  queryKey: ["users", "directory"],
  queryFn: ({ signal }) =>
    callApi(listUsers({ limit: DIRECTORY_LIMIT }, { signal }), schemas.ListUsersResponse),
  staleTime: 5 * 60_000,
});

/** The caller's session; the same `["me"]` cache entry as every feature. */
export const sessionQueryOptions = queryOptions({
  queryKey: ["me"],
  queryFn: ({ signal }) => callApi(getMe({ signal }), schemas.GetMeResponse),
  staleTime: 60_000,
});

/** ID to name from a directory page and the caller; pure, for tests and non-React code. */
export function nameMap(
  directory: DirectoryPage | undefined,
  me?: { id: string; displayName: string },
): Map<string, string> {
  const names = new Map((directory?.items ?? []).map((person) => [person.id, person.displayName]));
  if (me !== undefined && !names.has(me.id)) names.set(me.id, me.displayName);
  return names;
}

/**
 * Shared display names (UX WP3). People are shown by name, never by login, wherever the
 * caller may know the name: the directory (`listUsers`, staff only) first, then the caller's
 * own session (`GET /me`), else the ID as it is. Features use `useDisplayName()` instead of
 * loading the directory themselves, so the whole app shares one cache entry.
 *
 * `(userId) => name`: the directory's name, the caller's own name, else the ID. A caller
 * without directory access (an employee, `403`) still sees their own name.
 */
export function useDisplayName(): (userId: string) => string {
  const directory = useQuery(directoryQueryOptions);
  const me = useQuery(sessionQueryOptions);
  const names = useMemo(() => nameMap(directory.data, me.data?.user), [directory.data, me.data]);
  return useCallback((userId: string) => names.get(userId) ?? userId, [names]);
}

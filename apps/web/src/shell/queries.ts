import { queryOptions } from "@tanstack/react-query";
import { listQueues, schemas, search } from "@vibesoar/contracts-ts";

import { callApi } from "./api";

export type Queue = ReturnType<typeof schemas.ListQueuesResponse.parse>[number];
export type SearchHit = ReturnType<typeof schemas.SearchResponse.parse>[number];

/** Bounds from the `search` operation (q: 2 to 200 characters). */
export const SEARCH_MIN_LENGTH = 2;
export const SEARCH_MAX_LENGTH = 200;
export const SEARCH_LIMIT = 20;

/**
 * Query options the shell uses. Features may reuse them to share the cache.
 */
export const queuesQueryOptions = queryOptions({
  queryKey: ["queues"],
  queryFn: ({ signal }) => callApi(listQueues({ signal }), schemas.ListQueuesResponse),
});

export function searchQueryOptions(q: string) {
  return queryOptions({
    queryKey: ["search", q],
    queryFn: ({ signal }) =>
      callApi(search({ q, limit: SEARCH_LIMIT }, { signal }), schemas.SearchResponse),
    staleTime: 10_000,
  });
}

/**
 * What the caller may decide now (`listApprovalInbox`), for the "Approvals" count in the
 * menu and on the home page: the actions feature's query, so the inbox page, the ticket
 * page's decision panel and the counts share one request and one cache entry. Under
 * `["approvals", …]`, so a decision that invalidates `["approvals"]` refreshes it.
 * (Deep import: the actions index pulls in components that import the shell.)
 */
export { approvalInboxQueryOptions, INBOX_LIMIT as APPROVAL_INBOX_LIMIT } from "../actions/queries";

/** The number of items waiting for the caller (`total`, else the items listed). */
export function inboxCount(page: {
  items: readonly unknown[];
  total?: number | null | undefined;
}): number {
  return page.total ?? page.items.length;
}

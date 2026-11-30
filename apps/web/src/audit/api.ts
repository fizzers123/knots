import { infiniteQueryOptions, queryOptions } from "@tanstack/react-query";
import {
  getExportAuditRecordsUrl,
  listUsers,
  schemas,
  searchAuditRecords,
  verifyAuditChain,
  type AuditExportFormat,
  type AuditOutcome,
  type SearchAuditRecordsParams,
} from "@vibesoar/contracts-ts";

import { callApi } from "../shell/api";

type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

export type AuditPage = Parsed<typeof schemas.SearchAuditRecordsResponse>;
export type AuditRecord = AuditPage["items"][number];
export type VerifyReport = Parsed<typeof schemas.VerifyAuditChainResponse>;

/** Records per page on the audit page and in the work item's audit trail. */
export const AUDIT_PAGE_SIZE = 50;
export const SLOT_PAGE_SIZE = 20;

/** The filters of a search, without paging. */
export interface AuditFilters {
  actorId?: string;
  action?: string;
  /** Exact resource, for example `ticket:SEC-INC-48213`. */
  resource?: string;
  /** Resource prefix, for example `ticket:` for every work item. */
  resourcePrefix?: string;
  outcome?: AuditOutcome;
  since?: string;
  until?: string;
}

/**
 * The auditor's read-only audit API (VS-012): search (`searchAuditRecords`), the chain
 * check (`verifyAuditChain`) and the export URL (`exportAuditRecords`). Every answer is
 * validated with the generated zod schema, every filter with the query schema before it
 * is sent. Each call is itself written to the audit trail by the server (NFR-06).
 */
export const auditQueryKey = ["audit"] as const;

/**
 * Newest first, one page per call; `fetchNextPage` loads older records. Filters that fail
 * the contract's query schema are never sent (the page explains them before).
 */
export function auditRecordsQueryOptions(filters: AuditFilters, limit = AUDIT_PAGE_SIZE) {
  return infiniteQueryOptions({
    queryKey: [...auditQueryKey, "records", filters, limit] as const,
    queryFn: ({ pageParam, signal }) => {
      const params: SearchAuditRecordsParams = {
        ...filters,
        limit,
        ...(pageParam === "" ? {} : { cursor: pageParam }),
      };
      return callApi(searchAuditRecords(params, { signal }), schemas.SearchAuditRecordsResponse);
    },
    initialPageParam: "",
    getNextPageParam: (page: AuditPage) => page.nextCursor ?? undefined,
  });
}

export function filtersAreValid(filters: AuditFilters): boolean {
  return schemas.SearchAuditRecordsQueryParams.safeParse(filters).success;
}

/** Walks the whole chain on the server: kept for five minutes, refreshed on request. */
export const verifyQueryOptions = queryOptions({
  queryKey: [...auditQueryKey, "verify"] as const,
  queryFn: ({ signal }) => callApi(verifyAuditChain({ signal }), schemas.VerifyAuditChainResponse),
  staleTime: 5 * 60_000,
});

/** People by ID for display names (auditors hold a business role, so `listUsers` answers). */
export const auditPeopleQueryOptions = queryOptions({
  queryKey: [...auditQueryKey, "people"] as const,
  queryFn: ({ signal }) =>
    callApi(listUsers({ limit: 200 }, { signal }), schemas.ListUsersResponse),
  staleTime: 10 * 60_000,
});

/** A same-origin download link of one chain segment (the browser sends the session). */
export function exportUrl(format: AuditExportFormat, fromSeq: number, toSeq: number): string {
  return getExportAuditRecordsUrl({ format, fromSeq, toSeq });
}

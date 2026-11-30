import { infiniteQueryOptions, queryOptions } from "@tanstack/react-query";
import {
  Environment,
  createAccessRequest,
  createComment,
  createFirewallRequest,
  createSecurityReport,
  getMyRequest,
  getService,
  listActivity,
  listEntitlements,
  listFirewallObjects,
  listMyRequests,
  listServices,
  schemas,
  type PortalAccessRequestCreate,
  type PortalFirewallRequestCreate,
  type SecurityReportCreate,
  type TicketStatusFilter,
} from "@vibesoar/contracts-ts";

import { ApiError, type ResponseSchema } from "../shell/api";

export type MyRequest = ReturnType<typeof schemas.GetMyRequestResponse.parse>;
export type Entitlement = ReturnType<
  typeof schemas.ListEntitlementsResponse.parse
>["items"][number];
export type ActivityEntry = ReturnType<typeof schemas.ListActivityResponse.parse>["items"][number];
export type Service = ReturnType<typeof schemas.ListServicesResponse.parse>["items"][number];
export type ServiceInstance = NonNullable<
  ReturnType<typeof schemas.GetServiceResponse.parse>["instances"]
>[number];

/**
 * A failed portal call: status, code and the safe parts of `details`, never the server's
 * message. `reason` is `details.reason` of a 422, for example `not_in_catalog`; `fields` is
 * `details.fields` (or `details.field`), the request fields the answer is about;
 * `retryAfterSeconds` is `details.retryAfterSeconds` of a 429.
 */
export class PortalError extends ApiError {
  override name = "PortalError";

  constructor(
    status: number,
    code: string | undefined,
    override readonly reason: string | undefined,
    readonly fields: readonly string[],
    readonly retryAfterSeconds: number | undefined,
  ) {
    super("http", status, code, reason);
  }
}

function record(value: unknown): Readonly<Record<string, unknown>> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

const NAME_RE = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;

/** Reads `{code, details: {reason, field, fields, retryAfterSeconds}}`; ignores the rest. */
export function portalError(status: number, body: unknown): PortalError {
  const data = record(body);
  const code = typeof data?.code === "string" && NAME_RE.test(data.code) ? data.code : undefined;
  const details = record(data?.details);
  const reason =
    typeof details?.reason === "string" && NAME_RE.test(details.reason)
      ? details.reason
      : undefined;
  const named = Array.isArray(details?.fields) ? details.fields : [details?.field];
  const fields = named.filter(
    (field): field is string => typeof field === "string" && NAME_RE.test(field),
  );
  const retry = details?.retryAfterSeconds;
  const retryAfterSeconds =
    typeof retry === "number" && Number.isFinite(retry) && retry > 0 ? Math.ceil(retry) : undefined;
  return new PortalError(status, code, reason, fields, retryAfterSeconds);
}

/**
 * Like `callApi`, but a non-2xx answer becomes a `PortalError`. The queries and mutations
 * of the staff portal (KN-024) all go through it: every request body is checked with the
 * contract's zod schema before it leaves, and every answer is validated with the generated
 * zod schema (NFR-11).
 */
export async function callPortal<T>(
  request: Promise<{ data: unknown; status: number }>,
  schema: ResponseSchema<T>,
): Promise<T> {
  const response = await request;
  if (response.status < 200 || response.status >= 300) {
    throw portalError(response.status, response.data);
  }
  const parsed = schema.safeParse(response.data);
  if (!parsed.success) throw new ApiError("invalid_response", response.status, undefined);
  return parsed.data;
}

/** A body the contract rejects never leaves the browser; a valid one is sent unchanged. */
function checked<B>(schema: ResponseSchema<unknown>, body: B): B {
  if (!schema.safeParse(body).success) {
    throw new ApiError("invalid_response", 0, "invalid_request");
  }
  return body;
}

export function postSecurityReport(body: SecurityReportCreate): Promise<MyRequest> {
  return callPortal(
    createSecurityReport(checked(schemas.CreateSecurityReportBody, body)),
    schemas.CreateSecurityReportResponse,
  );
}

export function postAccessRequest(body: PortalAccessRequestCreate): Promise<MyRequest> {
  return callPortal(
    createAccessRequest(checked(schemas.CreateAccessRequestBody, body)),
    schemas.CreateAccessRequestResponse,
  );
}

export function postFirewallRequest(body: PortalFirewallRequestCreate): Promise<MyRequest> {
  return callPortal(
    createFirewallRequest(checked(schemas.CreateFirewallRequestBody, body)),
    schemas.CreateFirewallRequestResponse,
  );
}

/** A requester's reply: always `requester` visibility. */
export function postReply(ticketId: string, textMd: string): Promise<ActivityEntry> {
  return callPortal(
    createComment(
      ticketId,
      checked(schemas.CreateCommentBody, { textMd, visibility: "requester" as const }),
    ),
    schemas.CreateCommentResponse,
  );
}

/** Root key of everything the portal caches; the home page shares `["portal", "requests"]`. */
export const PORTAL_KEY = ["portal"] as const;
export const MY_REQUESTS_KEY = ["portal", "requests"] as const;
export const REQUESTS_PAGE = 50;
export const ENTITLEMENT_PAGE = 50;
/** The whole catalog, for the names of conflicting entitlements (contract maximum). */
export const ENTITLEMENT_CATALOG_LIMIT = 200;
export const SERVICE_LIMIT = 200;
export const ENTITLEMENT_QUERY_MIN = 2;

export function myRequestsQueryOptions(status: TicketStatusFilter) {
  return infiniteQueryOptions({
    queryKey: [...MY_REQUESTS_KEY, "list", status],
    queryFn: ({ pageParam, signal }) =>
      callPortal(
        listMyRequests(
          { status, limit: REQUESTS_PAGE, ...(pageParam === "" ? {} : { cursor: pageParam }) },
          { signal },
        ),
        schemas.ListMyRequestsResponse,
      ),
    initialPageParam: "",
    getNextPageParam: (page) => page.nextCursor ?? undefined,
  });
}

export function myRequestQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: [...MY_REQUESTS_KEY, "detail", ticketId],
    queryFn: ({ signal }) =>
      callPortal(getMyRequest(ticketId, { signal }), schemas.GetMyRequestResponse),
  });
}

export function repliesQueryKey(ticketId: string) {
  return [...PORTAL_KEY, "replies", ticketId] as const;
}

export function repliesQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: repliesQueryKey(ticketId),
    queryFn: ({ signal }) =>
      callPortal(
        listActivity(ticketId, { filter: "all", limit: 200 }, { signal }),
        schemas.ListActivityResponse,
      ),
  });
}

export function entitlementSearchQueryOptions(q: string) {
  const needle = q.trim();
  return queryOptions({
    queryKey: [...PORTAL_KEY, "entitlements", "search", needle],
    queryFn: ({ signal }) =>
      callPortal(
        listEntitlements(
          {
            limit: ENTITLEMENT_PAGE,
            ...(needle.length >= ENTITLEMENT_QUERY_MIN ? { q: needle } : {}),
          },
          { signal },
        ),
        schemas.ListEntitlementsResponse,
      ),
    staleTime: 60_000,
  });
}

export const entitlementCatalogQueryOptions = queryOptions({
  queryKey: [...PORTAL_KEY, "entitlements", "catalog"],
  queryFn: ({ signal }) =>
    callPortal(
      listEntitlements({ limit: ENTITLEMENT_CATALOG_LIMIT }, { signal }),
      schemas.ListEntitlementsResponse,
    ),
  staleTime: 5 * 60_000,
});

/**
 * The inventory is readable with a business role only; employees get 403. That is their
 * normal answer, so there is no retry: they fall back to typed IDs at once.
 */
export const inventoryServicesQueryOptions = queryOptions({
  queryKey: [...PORTAL_KEY, "inventory", "services"],
  queryFn: ({ signal }) =>
    callPortal(listServices({ limit: SERVICE_LIMIT }, { signal }), schemas.ListServicesResponse),
  staleTime: 5 * 60_000,
  retry: false,
});

/**
 * The employee-safe picker catalog (`listFirewallObjects`): zones, and the service
 * instances of one environment whose service holds internal data only. Never hosts.
 */
export function firewallObjectsQueryOptions(
  environment: (typeof Environment)[keyof typeof Environment],
  kind: "zone" | "service_instance",
) {
  return queryOptions({
    queryKey: [...PORTAL_KEY, "firewall-objects", environment, kind],
    queryFn: ({ signal }) =>
      callPortal(
        listFirewallObjects({ environment, kind, limit: SERVICE_LIMIT }, { signal }),
        schemas.ListFirewallObjectsResponse,
      ),
    staleTime: 5 * 60_000,
  });
}

export function inventoryServiceQueryOptions(serviceId: string) {
  return queryOptions({
    queryKey: [...PORTAL_KEY, "inventory", "service", serviceId],
    queryFn: ({ signal }) =>
      callPortal(getService(serviceId, { signal }), schemas.GetServiceResponse),
    staleTime: 5 * 60_000,
  });
}

import { queryOptions } from "@tanstack/react-query";
import { getCanaryOverview, listCanaryRuns, schemas } from "@vibesoar/contracts-ts";

import { canaryQueryKey } from "../flows/contentApi";
import { callApi } from "../shell/api";

type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

export type CanaryOverview = Parsed<typeof schemas.GetCanaryOverviewResponse>;
export type CanaryHealth = NonNullable<CanaryOverview["items"]>[number];
export type CanaryRun = Parsed<typeof schemas.ListCanaryRunsResponse>["items"][number];
export type CanaryStep = CanaryRun["steps"][number];

/** Canaries run every 15 minutes; the overview refreshes once a minute while open. */
export const CANARY_REFRESH_MS = 60_000;

/**
 * Canaries in PROD (LV-013 routes, ADR 0015): the overview of every flow with a version
 * in PROD and every automation rule, and the runs of one subject. Validated with the
 * generated zod schemas. Runs carry step names, statuses, durations and counts only.
 */
export const canaryOverviewQueryOptions = queryOptions({
  queryKey: [...canaryQueryKey, "overview"] as const,
  queryFn: ({ signal }) =>
    callApi(getCanaryOverview({ signal }), schemas.GetCanaryOverviewResponse),
  refetchInterval: CANARY_REFRESH_MS,
});

export interface CanarySubject {
  flowId?: string | null | undefined;
  automationId?: string | null | undefined;
}

/** The newest canary run of one flow or automation rule. */
export function latestCanaryRunQueryOptions(subject: CanarySubject) {
  const filter =
    subject.flowId != null
      ? { flowId: subject.flowId }
      : subject.automationId != null
        ? { automationId: subject.automationId }
        : {};
  return queryOptions({
    queryKey: [...canaryQueryKey, "runs", filter, 1] as const,
    queryFn: ({ signal }) =>
      callApi(listCanaryRuns({ ...filter, limit: 1 }, { signal }), schemas.ListCanaryRunsResponse),
    refetchInterval: CANARY_REFRESH_MS,
  });
}

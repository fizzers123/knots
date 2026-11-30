import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  getFlowPromotionGate,
  listFlowScenarioRuns,
  listFlowScenarios,
  listFlowShadowRuns,
  rollbackFlow,
  schemas,
  startFlowScenarioRuns,
  startFlowShadowRun,
  type FlowRollback,
} from "@vibesoar/contracts-ts";

import { call, checked, COMMIT_STALE_TIME, flowsQueryKey, type VersionTarget } from "./api";

type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

export type FlowScenario = Parsed<typeof schemas.ListFlowScenariosResponse>[number];
export type ScenarioRun = Parsed<typeof schemas.ListFlowScenarioRunsResponse>["items"][number];
export type ScenarioFailure = NonNullable<ScenarioRun["failures"]>[number];
export type ShadowRun = Parsed<typeof schemas.ListFlowShadowRunsResponse>["items"][number];
export type PromotionGate = Parsed<typeof schemas.GetFlowPromotionGateResponse>;
export type PromotionCheck = PromotionGate["checks"][number];

/** While a run is `running`, its list is polled this often. */
export const RUN_POLL_MS = 3_000;
const RUNS_LIMIT = 200;

/**
 * Content tests of a flow version (LV-012 routes, ADR 0015) and the rollback of a degraded
 * version (LV-013). Every response is validated with the generated zod schema, every body
 * before it is sent. Reports carry IDs, counts and field names, never values.
 */
function contentKey(flowId: string, version: number, part: string) {
  return [...flowsQueryKey, "content-tests", flowId, version, part] as const;
}

export function scenariosQueryOptions(flowId: string, version: number) {
  return queryOptions({
    queryKey: contentKey(flowId, version, "scenarios"),
    queryFn: ({ signal }) =>
      call(listFlowScenarios(flowId, version, { signal }), schemas.ListFlowScenariosResponse),
    staleTime: COMMIT_STALE_TIME,
  });
}

/** The TEST scenario runs of exactly this commit, newest first; polled while one runs. */
export function scenarioRunsQueryOptions(flowId: string, version: number, commitSha: string) {
  return queryOptions({
    queryKey: contentKey(flowId, version, "scenario-runs"),
    queryFn: ({ signal }) =>
      call(
        listFlowScenarioRuns(
          flowId,
          version,
          { environment: "TEST", commitSha, limit: RUNS_LIMIT },
          { signal },
        ),
        schemas.ListFlowScenarioRunsResponse,
      ),
    refetchInterval: (query) =>
      query.state.data?.items.some((run) => run.status === "running") === true
        ? RUN_POLL_MS
        : false,
  });
}

export function shadowRunsQueryOptions(flowId: string, version: number) {
  return queryOptions({
    queryKey: contentKey(flowId, version, "shadow-runs"),
    queryFn: ({ signal }) =>
      call(
        listFlowShadowRuns(flowId, version, { limit: 50 }, { signal }),
        schemas.ListFlowShadowRunsResponse,
      ),
    refetchInterval: (query) =>
      query.state.data?.items.some((run) => run.status === "running") === true
        ? RUN_POLL_MS
        : false,
  });
}

/** The gate for the caller (a preview: every completed shadow run counts). */
export function promotionGateQueryOptions(flowId: string, version: number) {
  return queryOptions({
    queryKey: contentKey(flowId, version, "gate"),
    queryFn: ({ signal }) =>
      call(getFlowPromotionGate(flowId, version, { signal }), schemas.GetFlowPromotionGateResponse),
  });
}

function useInvalidateContentTests() {
  const queryClient = useQueryClient();
  return ({ flowId, version }: VersionTarget) =>
    queryClient.invalidateQueries({
      queryKey: [...flowsQueryKey, "content-tests", flowId, version],
    });
}

export function useStartScenarioRuns() {
  const invalidate = useInvalidateContentTests();
  return useMutation({
    mutationFn: ({ flowId, version, commitSha }: VersionTarget & { commitSha: string }) =>
      call(
        startFlowScenarioRuns(
          flowId,
          version,
          checked(schemas.StartFlowScenarioRunsBody, { commitSha }),
        ),
        schemas.StartFlowScenarioRunsResponse,
      ),
    onSettled: (_data, _error, target) => invalidate(target),
  });
}

export function useStartShadowRun() {
  const invalidate = useInvalidateContentTests();
  return useMutation({
    mutationFn: ({ flowId, version, commitSha }: VersionTarget & { commitSha: string }) =>
      call(
        startFlowShadowRun(flowId, version, checked(schemas.StartFlowShadowRunBody, { commitSha })),
        schemas.StartFlowShadowRunResponse,
      ),
    onSettled: (_data, _error, target) => invalidate(target),
  });
}

/** Prefix of the canary queries (`src/admin/canaryApi.ts`), refreshed after a rollback. */
export const canaryQueryKey = ["canary"] as const;

/** Rolls PROD back from a degraded version; any platform admin, audited (LIVE L10). */
export function useRollbackFlow() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ flowId, body }: { flowId: string; body: FlowRollback }) =>
      call(
        rollbackFlow(flowId, checked(schemas.RollbackFlowBody, body)),
        schemas.RollbackFlowResponse,
      ),
    onSettled: () =>
      Promise.all([
        queryClient.invalidateQueries({ queryKey: flowsQueryKey }),
        queryClient.invalidateQueries({ queryKey: canaryQueryKey }),
      ]),
  });
}

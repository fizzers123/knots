import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  approveReprocessRun,
  listFlowReprocessRuns,
  rejectReprocessRun,
  requestFlowReprocess,
  schemas,
  startFlowShadowRun,
  type ReprocessDecision,
  type ReprocessRequest,
} from "@vibesoar/contracts-ts";

import { ApiError } from "../shell/api";
import { call, checked, flowErrorKey, flowsQueryKey, InvalidRequestError } from "./api";

type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

export type ReprocessRun = Parsed<typeof schemas.ListFlowReprocessRunsResponse>["items"][number];

/** The shadow runs and the gate of this version: the key prefix of `contentApi.ts`. */
function contentTestsKey(flowId: string, version: number) {
  return [...flowsQueryKey, "content-tests", flowId, version];
}

/** While a run is approved or running, the list refreshes this often. */
const ACTIVE_REFRESH_MS = 5_000;

/**
 * Reprocessing runs of a flow (LY-020 operations, LAYERS L9). Every response here is
 * validated with the generated zod schema, every body before it is sent.
 */
export function reprocessRunsQueryOptions(flowId: string) {
  return queryOptions({
    queryKey: [...flowsQueryKey, "reprocess-runs", flowId] as const,
    queryFn: ({ signal }) =>
      call(
        listFlowReprocessRuns(flowId, { limit: 20 }, { signal }),
        schemas.ListFlowReprocessRunsResponse,
      ),
    refetchInterval: (query) =>
      (query.state.data?.items ?? []).some(
        (run) => run.status === "approved" || run.status === "running",
      )
        ? ACTIVE_REFRESH_MS
        : false,
  });
}

export function useRequestReprocess() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ flowId, body }: { flowId: string; body: ReprocessRequest }) =>
      call(
        requestFlowReprocess(flowId, checked(schemas.RequestFlowReprocessBody, body)),
        schemas.RequestFlowReprocessResponse,
      ),
    onSettled: (_data, _error, { flowId }) =>
      queryClient.invalidateQueries({ queryKey: reprocessRunsQueryOptions(flowId).queryKey }),
  });
}

export type Decision = "approve" | "reject";

export function useDecideReprocess(flowId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      runId,
      decision,
      body,
    }: {
      runId: string;
      decision: Decision;
      body: ReprocessDecision;
    }) =>
      decision === "approve"
        ? call(
            approveReprocessRun(runId, checked(schemas.ApproveReprocessRunBody, body)),
            schemas.ApproveReprocessRunResponse,
          )
        : call(
            rejectReprocessRun(runId, checked(schemas.RejectReprocessRunBody, body)),
            schemas.RejectReprocessRunResponse,
          ),
    onSettled: () =>
      queryClient.invalidateQueries({ queryKey: reprocessRunsQueryOptions(flowId).queryKey }),
  });
}

export interface RecordedShadowTarget {
  flowId: string;
  version: number;
  commitSha: string;
  batches: number;
  window: { from: string; to: string };
}

/** A shadow run over recorded Bronze batches instead of the next live polls (L8). */
export function useStartRecordedShadowRun() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ flowId, version, commitSha, batches, window }: RecordedShadowTarget) =>
      call(
        startFlowShadowRun(
          flowId,
          version,
          checked(schemas.StartFlowShadowRunBody, { commitSha, batches, recorded: window }),
        ),
        schemas.StartFlowShadowRunResponse,
      ),
    onSettled: (_data, _error, { flowId, version }) =>
      queryClient.invalidateQueries({ queryKey: contentTestsKey(flowId, version) }),
  });
}

const LAYER_REASONS: ReadonlySet<string> = new Set([
  "not_recorded",
  "recorded_window",
  "prod_changed",
  "prod_not_newer",
  "window_outside_retention",
  "justification_missing",
  "own_request",
  "not_requested",
  "no_rule",
]);

/** Catalog key of a failed reprocess or recorded shadow request; flows keys otherwise. */
export function layerFlowErrorKey(error: unknown): string {
  if (error instanceof InvalidRequestError) return "flows.error.invalid";
  if (error instanceof ApiError) {
    const reason = error.reason ?? error.code;
    if (reason !== undefined && LAYER_REASONS.has(reason)) return `flows.layers.refusal.${reason}`;
  }
  return flowErrorKey(error);
}

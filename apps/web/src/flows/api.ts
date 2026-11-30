import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  deployFlowVersionToTest,
  disableFlow,
  enableFlow,
  getFlow,
  getFlowTestReport,
  getFlowVersionContent,
  listFlowRuns,
  listFlows,
  promoteFlowVersionToProd,
  schemas,
  syncFlowVersions,
  type FlowDeploy,
  type FlowPromote,
  type RunEnvironment,
} from "@vibesoar/contracts-ts";

import { parseStepUp } from "../access/api";
import { ApiError, callApi, type ResponseSchema } from "../shell/api";
import { contentErrorKey } from "./contentErrors";

type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

export type Flow = Parsed<typeof schemas.GetFlowResponse>;
export type FlowVersion = NonNullable<Flow["versions"]>[number];
export type FlowTestReport = Parsed<typeof schemas.GetFlowTestReportResponse>;
export type FlowVersionContent = Parsed<typeof schemas.GetFlowVersionContentResponse>;
export type NotebookCell = FlowVersionContent["notebook"]["cells"][number];
export type NotebookOutput = NonNullable<NotebookCell["outputs"]>[number];
export type FlowRunPage = Parsed<typeof schemas.ListFlowRunsResponse>;
export type FlowRun = FlowRunPage["items"][number];
export type FlowSyncResult = Parsed<typeof schemas.SyncFlowVersionsResponse>;

/** `401 step_up_required`: the action needs a fresh MFA; carries a vetted same-origin path. */
export class FlowStepUpError extends ApiError {
  override name = "FlowStepUpError";

  constructor(readonly stepUpUrl: string) {
    super("http", 401, "step_up_required");
  }
}

/** A request body that fails its contract schema is never sent. */
export class InvalidRequestError extends Error {
  override name = "InvalidRequestError";
}

/**
 * `409 conflict` of `promoteFlowVersionToProd` refused by the promotion gate (LIVE L8):
 * carries the gate from `details.gate`, validated with the gate's zod schema.
 */
export class PromotionRefusedError extends ApiError {
  override name = "PromotionRefusedError";

  constructor(
    readonly gate: ReturnType<typeof schemas.GetFlowPromotionGateResponse.parse>,
    reason: string | undefined,
  ) {
    super("http", 409, "conflict", reason);
  }
}

function refusedGate(status: number, data: unknown): PromotionRefusedError | undefined {
  if (status !== 409 || typeof data !== "object" || data === null || !("details" in data)) {
    return undefined;
  }
  const details: unknown = (data as { details: unknown }).details;
  if (typeof details !== "object" || details === null || !("gate" in details)) return undefined;
  const gate = schemas.GetFlowPromotionGateResponse.safeParse((details as { gate: unknown }).gate);
  if (!gate.success) return undefined;
  const reason: unknown = "reason" in details ? (details as { reason: unknown }).reason : undefined;
  return new PromotionRefusedError(
    gate.data,
    typeof reason === "string" && /^[a-z][a-z0-9_]{1,63}$/.test(reason) ? reason : undefined,
  );
}

/**
 * Every response is validated with the generated zod schema (KN-014 operations); error
 * bodies are reduced to their contract code, so response text never reaches the UI.
 */
export async function call<T>(
  request: Promise<{ data: unknown; status: number }>,
  schema: ResponseSchema<T>,
): Promise<T> {
  const response = await request;
  const stepUp = parseStepUp(response.status, response.data);
  if (stepUp !== undefined) throw new FlowStepUpError(stepUp);
  const refused = refusedGate(response.status, response.data);
  if (refused !== undefined) throw refused;
  return callApi(Promise.resolve(response), schema);
}

/** Every request body is validated with its contract schema before it is sent. */
export function checked<T>(
  schema: { safeParse(input: unknown): { success: boolean } },
  body: T,
): T {
  if (!schema.safeParse(body).success) throw new InvalidRequestError("Invalid request body");
  return body;
}

/** A version is a commit: its content never changes. */
export const COMMIT_STALE_TIME = Infinity;

/** Prefix of every flows query; invalidated after each write. */
export const flowsQueryKey = ["flows"] as const;

export const flowsQueryOptions = queryOptions({
  queryKey: [...flowsQueryKey, "list"] as const,
  queryFn: ({ signal }) => call(listFlows({ signal }), schemas.ListFlowsResponse),
});

export function flowQueryOptions(flowId: string) {
  return queryOptions({
    queryKey: [...flowsQueryKey, "flow", flowId] as const,
    queryFn: ({ signal }) => call(getFlow(flowId, { signal }), schemas.GetFlowResponse),
  });
}

export function versionContentQueryOptions(flowId: string, version: number) {
  return queryOptions({
    queryKey: [...flowsQueryKey, "content", flowId, version] as const,
    queryFn: ({ signal }) =>
      call(
        getFlowVersionContent(flowId, version, { signal }),
        schemas.GetFlowVersionContentResponse,
      ),
    staleTime: COMMIT_STALE_TIME,
  });
}

export function testReportQueryOptions(flowId: string, version: number) {
  return queryOptions({
    queryKey: [...flowsQueryKey, "report", flowId, version] as const,
    queryFn: ({ signal }) =>
      call(getFlowTestReport(flowId, version, { signal }), schemas.GetFlowTestReportResponse),
  });
}

export const RUNS_PAGE_SIZE = 20;

/** An optional query parameter is left out, never sent as null. */
function environmentParam(environment: RunEnvironment | undefined) {
  return environment === undefined ? {} : { environment };
}

/** Runs of a flow, newest first; `limit: 1` gives the latest run of an environment. */
export function runsQueryOptions(
  flowId: string,
  environment: RunEnvironment | undefined,
  limit = RUNS_PAGE_SIZE,
) {
  return queryOptions({
    queryKey: [...flowsQueryKey, "runs", flowId, environment ?? "all", limit] as const,
    queryFn: ({ signal }) =>
      call(
        listFlowRuns(flowId, { limit, ...environmentParam(environment) }, { signal }),
        schemas.ListFlowRunsResponse,
      ),
  });
}

function useInvalidateFlows() {
  const queryClient = useQueryClient();
  return () => queryClient.invalidateQueries({ queryKey: flowsQueryKey });
}

export function useSyncFlows() {
  const invalidate = useInvalidateFlows();
  return useMutation({
    mutationFn: () => call(syncFlowVersions(), schemas.SyncFlowVersionsResponse),
    onSuccess: invalidate,
  });
}

export interface VersionTarget {
  flowId: string;
  version: number;
}

export function useDeployToTest() {
  const invalidate = useInvalidateFlows();
  return useMutation({
    mutationFn: ({ flowId, version, body }: VersionTarget & { body: FlowDeploy }) =>
      call(
        deployFlowVersionToTest(
          flowId,
          version,
          checked(schemas.DeployFlowVersionToTestBody, body),
        ),
        schemas.DeployFlowVersionToTestResponse,
      ),
    onSuccess: invalidate,
  });
}

export function usePromoteToProd() {
  const invalidate = useInvalidateFlows();
  return useMutation({
    mutationFn: ({ flowId, version, body }: VersionTarget & { body: FlowPromote }) =>
      call(
        promoteFlowVersionToProd(
          flowId,
          version,
          checked(schemas.PromoteFlowVersionToProdBody, body),
        ),
        schemas.PromoteFlowVersionToProdResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useToggleFlow() {
  const invalidate = useInvalidateFlows();
  return useMutation({
    mutationFn: ({
      flowId,
      enable,
      reason,
    }: {
      flowId: string;
      enable: boolean;
      reason: string;
    }) =>
      enable
        ? call(
            enableFlow(flowId, checked(schemas.EnableFlowBody, { reason })),
            schemas.EnableFlowResponse,
          )
        : call(
            disableFlow(flowId, checked(schemas.DisableFlowBody, { reason })),
            schemas.DisableFlowResponse,
          ),
    onSuccess: invalidate,
  });
}

/**
 * Catalog key explaining a failed flows request. Only the contract's code and the
 * machine-readable `details.reason` are used, never the server's message. The flows API
 * answers 403 or 409 with the policy reason in `details.reason`.
 */
export function flowErrorKey(error: unknown): string {
  if (error instanceof InvalidRequestError) return "flows.error.invalid";
  if (!(error instanceof ApiError)) return "flows.error.failed";
  const content = contentErrorKey(error);
  if (content !== undefined) return content;
  switch (error.reason ?? error.code) {
    case "scenarios_missing":
      return "flows.error.scenariosMissing";
    case "scenarios_failed":
      return "flows.error.scenariosFailed";
    case "shadow_insufficient":
      return "flows.error.shadowInsufficient";
    case "shadow_not_reviewed":
      return "flows.gate.refusal.shadow_not_reviewed";
    case "own_commit":
      return "flows.error.ownCommit";
    case "own_deployment":
      return "flows.error.ownDeployment";
    case "test_run_missing":
      return "flows.error.testRunMissing";
    case "author_not_admin":
      return "flows.error.authorNotAdmin";
    case "test_insufficient":
      return "flows.error.testInsufficient";
    case "not_in_test":
      return "flows.error.notInTest";
    case "not_deployable":
      return "flows.error.notDeployable";
    case "hash_mismatch":
      return "flows.error.hashMismatch";
    case "step_up_required":
    case "mfa_required":
      return "flows.error.stepUp";
    default:
      break;
  }
  if (error.kind === "invalid_response") return "flows.error.invalidResponse";
  if (error.status === 403) return "flows.error.forbidden";
  if (error.status === 404) return "flows.error.notFound";
  if (error.status === 409) return "flows.error.conflict";
  if (error.status === 422) return "flows.error.invalid";
  if (error.status === 429) return "flows.error.rateLimited";
  if (error.status === 503) return "flows.error.unavailable";
  return "flows.error.failed";
}

import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  approveConnectorVersionOwner,
  deployConnectorVersionToTest,
  emergencyStopConnector,
  getConnectorActionDetail,
  getConnectorAsOf,
  getConnectorEvidence,
  getConnectorPromotionGate,
  getConnectorVersion,
  getConnectorVersionDiff,
  listConnectorDefinitions,
  listConnectorScenarioRuns,
  listConnectorShadowRuns,
  listConnectorTestRuns,
  listConnectorVersions,
  markConnectorVersionDegraded,
  promoteConnectorVersionToProd,
  resumeConnector,
  rollbackConnector,
  schemas,
  startConnectorScenarioRuns,
  startConnectorTestRun,
  syncConnectorDefinitions,
  type ConnectorDeploy,
  type ConnectorMarkDegraded,
  type ConnectorOwnerApprove,
  type ConnectorPromote,
  type ConnectorResume,
  type ConnectorRollback,
  type ConnectorStop,
} from "@vibesoar/contracts-ts";

import { parseStepUp } from "../access/api";
import { ApiError, callApi, type ResponseSchema } from "../shell/api";

/**
 * Connector life cycle API (CN-020 routes, ADR 0018 section 8). Every response is
 * validated with the generated zod schema, every request body before it is sent. Error
 * bodies are reduced to their contract code and `details.reason`; response text never
 * reaches the UI. A refused promotion carries the gate, validated with the gate's schema.
 */
type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

export type ConnectorDefinition = Parsed<typeof schemas.ListConnectorDefinitionsResponseItem>;
export type ConnectorVersionPage = Parsed<typeof schemas.ListConnectorVersionsResponse>;
export type ConnectorVersion = ConnectorVersionPage["items"][number];
export type ConnectorVersionDetail = Parsed<typeof schemas.GetConnectorVersionResponse>;
export type ConnectorDocument = NonNullable<ConnectorVersionDetail["documents"]>[number];
export type ConnectorCheck = NonNullable<ConnectorVersionDetail["checks"]>[number];
export type ConnectorDiff = Parsed<typeof schemas.GetConnectorVersionDiffResponse>;
export type ConnectorDiffLine = NonNullable<ConnectorDiff["lines"]>[number];
export type ConnectorTestRun = Parsed<typeof schemas.ListConnectorTestRunsResponseItem>;
export type ConnectorScenarioRun = Parsed<typeof schemas.ListConnectorScenarioRunsResponseItem>;
export type ConnectorShadowRun = Parsed<typeof schemas.ListConnectorShadowRunsResponseItem>;
export type GateData = Parsed<typeof schemas.GetConnectorPromotionGateResponse>;
export type ConnectorGateCheck = GateData["checks"][number];
export type ConnectorActionDetail = Parsed<typeof schemas.GetConnectorActionDetailResponse>;
export type ConnectorEvidence = Parsed<typeof schemas.GetConnectorEvidenceResponse>;
export type ConnectorAsOf = Parsed<typeof schemas.GetConnectorAsOfResponse>;

/** `401 step_up_required`: the step needs a fresh MFA; carries a vetted same-origin path. */
export class ConnectorStepUpError extends ApiError {
  override name = "ConnectorStepUpError";

  constructor(readonly stepUpUrl: string) {
    super("http", 401, "step_up_required");
  }
}

/** A request body that fails its contract schema is never sent. */
export class InvalidConnectorRequestError extends Error {
  override name = "InvalidConnectorRequestError";
}

/** `409` (or `403`) of `promoteConnectorVersionToProd` with `details.gate`. */
export class ConnectorPromotionRefusedError extends ApiError {
  override name = "ConnectorPromotionRefusedError";

  constructor(
    readonly gate: GateData,
    status: number,
    reason: string | undefined,
  ) {
    super("http", status, status === 403 ? "forbidden" : "conflict", reason);
  }
}

const REASON_RE = /^[a-z][a-z0-9_]{1,63}$/;

function refusedGate(status: number, data: unknown): ConnectorPromotionRefusedError | undefined {
  if ((status !== 409 && status !== 403) || typeof data !== "object" || data === null) {
    return undefined;
  }
  if (!("details" in data)) return undefined;
  const details: unknown = (data as { details: unknown }).details;
  if (typeof details !== "object" || details === null || !("gate" in details)) return undefined;
  const gate = schemas.GetConnectorPromotionGateResponse.safeParse(
    (details as { gate: unknown }).gate,
  );
  if (!gate.success) return undefined;
  const reason: unknown = "reason" in details ? (details as { reason: unknown }).reason : undefined;
  return new ConnectorPromotionRefusedError(
    gate.data,
    status,
    typeof reason === "string" && REASON_RE.test(reason) ? reason : undefined,
  );
}

async function call<T>(
  request: Promise<{ data: unknown; status: number }>,
  schema: ResponseSchema<T>,
): Promise<T> {
  const response = await request;
  const stepUp = parseStepUp(response.status, response.data);
  if (stepUp !== undefined) throw new ConnectorStepUpError(stepUp);
  const refused = refusedGate(response.status, response.data);
  if (refused !== undefined) throw refused;
  return callApi(Promise.resolve(response), schema);
}

function checked<T>(schema: { safeParse(input: unknown): { success: boolean } }, body: T): T {
  if (!schema.safeParse(body).success) {
    throw new InvalidConnectorRequestError("Invalid request body");
  }
  return body;
}

/** Prefix of every connectors query; invalidated after each write. */
export const connectorsQueryKey = ["connectors"] as const;

export const definitionsQueryOptions = queryOptions({
  queryKey: [...connectorsQueryKey, "definitions"] as const,
  queryFn: ({ signal }) =>
    call(listConnectorDefinitions({ signal }), schemas.ListConnectorDefinitionsResponse),
});

export const VERSIONS_PAGE_SIZE = 50;

export function versionsQueryOptions(connectorId: string) {
  return queryOptions({
    queryKey: [...connectorsQueryKey, "versions", connectorId] as const,
    queryFn: ({ signal }) =>
      call(
        listConnectorVersions(connectorId, { limit: VERSIONS_PAGE_SIZE }, { signal }),
        schemas.ListConnectorVersionsResponse,
      ),
  });
}

export function versionQueryOptions(connectorId: string, version: number) {
  return queryOptions({
    queryKey: [...connectorsQueryKey, "version", connectorId, version] as const,
    queryFn: ({ signal }) =>
      call(
        getConnectorVersion(connectorId, version, { signal }),
        schemas.GetConnectorVersionResponse,
      ),
  });
}

export function diffQueryOptions(connectorId: string, version: number, against: string) {
  return queryOptions({
    queryKey: [...connectorsQueryKey, "diff", connectorId, version, against] as const,
    queryFn: ({ signal }) =>
      call(
        getConnectorVersionDiff(connectorId, version, { against }, { signal }),
        schemas.GetConnectorVersionDiffResponse,
      ),
  });
}

/** Test, scenario and shadow runs poll while one of them runs. */
export const RUNS_REFRESH_MS = 3_000;

function running(runs: readonly { status: string }[] | undefined): number | false {
  return (runs ?? []).some((run) => run.status === "running") ? RUNS_REFRESH_MS : false;
}

export function testRunsQueryOptions(connectorId: string, version: number) {
  return queryOptions({
    queryKey: [...connectorsQueryKey, "test-runs", connectorId, version] as const,
    queryFn: ({ signal }) =>
      call(
        listConnectorTestRuns(connectorId, version, { signal }),
        schemas.ListConnectorTestRunsResponse,
      ),
    refetchInterval: (query) => running(query.state.data),
  });
}

export function scenarioRunsQueryOptions(connectorId: string, version: number) {
  return queryOptions({
    queryKey: [...connectorsQueryKey, "scenario-runs", connectorId, version] as const,
    queryFn: ({ signal }) =>
      call(
        listConnectorScenarioRuns(connectorId, version, { signal }),
        schemas.ListConnectorScenarioRunsResponse,
      ),
    refetchInterval: (query) => running(query.state.data),
  });
}

export function shadowRunsQueryOptions(connectorId: string, version: number) {
  return queryOptions({
    queryKey: [...connectorsQueryKey, "shadow-runs", connectorId, version] as const,
    queryFn: ({ signal }) =>
      call(
        listConnectorShadowRuns(connectorId, version, { signal }),
        schemas.ListConnectorShadowRunsResponse,
      ),
  });
}

export function gateQueryOptions(connectorId: string, version: number) {
  return queryOptions({
    queryKey: [...connectorsQueryKey, "gate", connectorId, version] as const,
    queryFn: ({ signal }) =>
      call(
        getConnectorPromotionGate(connectorId, version, { signal }),
        schemas.GetConnectorPromotionGateResponse,
      ),
  });
}

export function actionQueryOptions(connectorId: string, actionId: string) {
  return queryOptions({
    queryKey: [...connectorsQueryKey, "action", connectorId, actionId] as const,
    queryFn: ({ signal }) =>
      call(
        getConnectorActionDetail(connectorId, actionId, { signal }),
        schemas.GetConnectorActionDetailResponse,
      ),
  });
}

/** Reading the evidence bundle is audited (`connector.evidence_read`): never prefetched. */
export function evidenceQueryOptions(connectorId: string, version: number) {
  return queryOptions({
    queryKey: [...connectorsQueryKey, "evidence", connectorId, version] as const,
    queryFn: ({ signal }) =>
      call(
        getConnectorEvidence(connectorId, version, { signal }),
        schemas.GetConnectorEvidenceResponse,
      ),
    staleTime: Infinity,
  });
}

export function asOfQueryOptions(connectorId: string, at: string) {
  return queryOptions({
    queryKey: [...connectorsQueryKey, "as-of", connectorId, at] as const,
    queryFn: ({ signal }) =>
      call(getConnectorAsOf(connectorId, { at }, { signal }), schemas.GetConnectorAsOfResponse),
  });
}

function useInvalidateConnectors() {
  const queryClient = useQueryClient();
  return () => queryClient.invalidateQueries({ queryKey: connectorsQueryKey });
}

export interface VersionTarget {
  connectorId: string;
  version: number;
}

export function useSyncConnectors() {
  const invalidate = useInvalidateConnectors();
  return useMutation({
    mutationFn: () => call(syncConnectorDefinitions(), schemas.SyncConnectorDefinitionsResponse),
    onSuccess: invalidate,
  });
}

export function useStartTestRun() {
  const invalidate = useInvalidateConnectors();
  return useMutation({
    mutationFn: ({
      connectorId,
      version,
      compiledSha256,
    }: VersionTarget & { compiledSha256: string }) =>
      call(
        startConnectorTestRun(
          connectorId,
          version,
          checked(schemas.StartConnectorTestRunBody, { compiledSha256 }),
        ),
        schemas.StartConnectorTestRunResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useStartScenarioRuns() {
  const invalidate = useInvalidateConnectors();
  return useMutation({
    mutationFn: ({ connectorId, version, commitSha }: VersionTarget & { commitSha: string }) =>
      call(
        startConnectorScenarioRuns(
          connectorId,
          version,
          checked(schemas.StartConnectorScenarioRunsBody, { commitSha }),
        ),
        schemas.StartConnectorScenarioRunsResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useDeployToTest() {
  const invalidate = useInvalidateConnectors();
  return useMutation({
    mutationFn: ({ connectorId, version, body }: VersionTarget & { body: ConnectorDeploy }) =>
      call(
        deployConnectorVersionToTest(
          connectorId,
          version,
          checked(schemas.DeployConnectorVersionToTestBody, body),
        ),
        schemas.DeployConnectorVersionToTestResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useApproveOwner() {
  const invalidate = useInvalidateConnectors();
  return useMutation({
    mutationFn: ({ connectorId, version, body }: VersionTarget & { body: ConnectorOwnerApprove }) =>
      call(
        approveConnectorVersionOwner(
          connectorId,
          version,
          checked(schemas.ApproveConnectorVersionOwnerBody, body),
        ),
        schemas.ApproveConnectorVersionOwnerResponse,
      ),
    onSuccess: invalidate,
  });
}

export function usePromote() {
  const invalidate = useInvalidateConnectors();
  return useMutation({
    mutationFn: ({ connectorId, version, body }: VersionTarget & { body: ConnectorPromote }) =>
      call(
        promoteConnectorVersionToProd(
          connectorId,
          version,
          checked(schemas.PromoteConnectorVersionToProdBody, body),
        ),
        schemas.PromoteConnectorVersionToProdResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useMarkDegraded() {
  const invalidate = useInvalidateConnectors();
  return useMutation({
    mutationFn: ({ connectorId, version, body }: VersionTarget & { body: ConnectorMarkDegraded }) =>
      call(
        markConnectorVersionDegraded(
          connectorId,
          version,
          checked(schemas.MarkConnectorVersionDegradedBody, body),
        ),
        schemas.MarkConnectorVersionDegradedResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useRollback() {
  const invalidate = useInvalidateConnectors();
  return useMutation({
    mutationFn: ({ connectorId, body }: { connectorId: string; body: ConnectorRollback }) =>
      call(
        rollbackConnector(connectorId, checked(schemas.RollbackConnectorBody, body)),
        schemas.RollbackConnectorResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useEmergencyStop() {
  const invalidate = useInvalidateConnectors();
  return useMutation({
    mutationFn: ({ connectorId, body }: { connectorId: string; body: ConnectorStop }) =>
      call(
        emergencyStopConnector(connectorId, checked(schemas.EmergencyStopConnectorBody, body)),
        schemas.EmergencyStopConnectorResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useResume() {
  const invalidate = useInvalidateConnectors();
  return useMutation({
    mutationFn: ({ connectorId, body }: { connectorId: string; body: ConnectorResume }) =>
      call(
        resumeConnector(connectorId, checked(schemas.ResumeConnectorBody, body)),
        schemas.ResumeConnectorResponse,
      ),
    onSuccess: invalidate,
  });
}

/** `ConnectorGateRefusal`: the promotion gate. */
const GATE_REFUSAL_REASONS = [
  "not_validated",
  "not_in_test",
  "hash_mismatch",
  "not_promotable",
  "kinds_missing",
  "kinds_failed",
  "guardrails_missing",
  "guardrails_failed",
  "replay_missing",
  "replay_failed",
  "coverage_insufficient",
  "purity_missing",
  "purity_failed",
  "scenarios_missing",
  "scenarios_failed",
  "shadow_insufficient",
  "shadow_not_reviewed",
  "shadow_missing_unconfirmed",
  "plan_shadow_not_reviewed",
  "action_in_use",
  "automation_risk_raised",
  "owner_approval_missing",
  "owner_approval_stale",
  "owner_not_in_team",
  "owner_conflict",
  "owner_team_missing",
  "owner_team_unknown",
  "own_commit",
  "own_contribution",
  "own_deployment",
  "promoter_not_admin",
  "justification_missing",
  "no_rule",
] as const;

/** `ConnectorRefusal`. */
const CONNECTOR_REFUSAL_REASONS = [
  "wrong_resource",
  "not_in_prod",
  "owner_approval_not_required",
  "not_degraded",
  "no_previous_version",
  "not_immediate_predecessor",
  "version_mismatch",
  "restore_blocked",
  "previous_fails_checks",
  "already_stopped",
  "not_stopped",
  "stop_mismatch",
  "same_person",
] as const;

/** The life cycle routes (CN-020). */
const LIFE_CYCLE_REASONS = [
  "not_compiled",
  "not_deployable",
  "playbooks_unavailable",
  "stale_commit",
  "scenario_runs_running",
  "test_run_running",
  "sync_running",
  "no_prod_version",
  "already_approved",
  "already_degraded",
  "same_version",
  "not_comparable",
  "repository_unavailable",
  "prod_unreadable",
] as const;

/** The content lint (AN-071). */
const CONTENT_LINT_REASONS = [
  "lint_blocking",
  "lint_unavailable",
  "lint_config_unavailable",
  "own_waiver_request",
] as const;

/** Refusal reasons the catalog explains (`connectors.reason.<reason>`). */
export const KNOWN_REASONS: ReadonlySet<string> = new Set([
  ...GATE_REFUSAL_REASONS,
  ...CONNECTOR_REFUSAL_REASONS,
  ...LIFE_CYCLE_REASONS,
  ...CONTENT_LINT_REASONS,
]);

/** Catalog key of a refusal reason, or `undefined` for one the catalog does not know. */
export function reasonKey(reason: string | null | undefined): string | undefined {
  return reason != null && KNOWN_REASONS.has(reason) ? `connectors.reason.${reason}` : undefined;
}

/**
 * Catalog key explaining a failed connectors request: from the contract's code and the
 * machine-readable `details.reason` only, never the server's message.
 */
export function connectorErrorKey(error: unknown): string {
  if (error instanceof InvalidConnectorRequestError) return "connectors.error.invalid";
  if (!(error instanceof ApiError)) return "connectors.error.failed";
  const known = reasonKey(error.reason);
  if (known !== undefined) return known;
  if (error.code === "step_up_required" || error.code === "mfa_required") {
    return "connectors.error.stepUp";
  }
  if (error.kind === "invalid_response") return "connectors.error.invalidResponse";
  if (error.status === 403) return "connectors.error.forbidden";
  if (error.status === 404) return "connectors.error.notFound";
  if (error.status === 409) return "connectors.error.conflict";
  if (error.status === 422) return "connectors.error.invalid";
  if (error.status === 429) return "connectors.error.rateLimited";
  if (error.status === 503) return "connectors.error.unavailable";
  return "connectors.error.failed";
}

import { queryOptions, useQuery } from "@tanstack/react-query";
import {
  createActionRun,
  decideApproval,
  decideSuppression,
  decideTicket,
  getActionRun,
  getMe,
  listActionRuns,
  listActions,
  listApprovalInbox,
  listApprovals,
  listConnectors,
  schemas,
} from "@vibesoar/contracts-ts";

import { callApi } from "../shell/api";

export type ActionDefinition = ReturnType<typeof schemas.ListActionsResponse.parse>[number];
export type ActionRun = ReturnType<typeof schemas.GetActionRunResponse.parse>;
export type ActionRunStatus = ActionRun["status"];
export type RiskClass = ActionDefinition["riskClass"];
export type Capability = ActionDefinition["capability"];
export type Approval = ReturnType<typeof schemas.ListApprovalsResponse.parse>["items"][number];
export type ApprovalDecision = NonNullable<Approval["decision"]>;
export type Me = ReturnType<typeof schemas.GetMeResponse.parse>;
export type ActionParams = Record<string, unknown>;
export type ActionTarget = NonNullable<ActionRun["targetDetails"]>[number];
export type ApprovalInboxItem = ReturnType<
  typeof schemas.ListApprovalInboxResponse.parse
>["items"][number];
export type Connector = ReturnType<typeof schemas.ListConnectorsResponse.parse>[number];

/**
 * Query keys for actions and approvals. Every query and call of this module validates
 * its response with the generated zod schema through callApi (NFR-11).
 */
export const actionKeys = {
  catalog: ["actions"] as const,
  runs: (ticketId: string) => ["tickets", ticketId, "action-runs"] as const,
  run: (runId: string) => ["action-runs", runId] as const,
  /** Prefix of every approvals query (pending steps and the inbox). */
  approvalsAll: ["approvals"] as const,
  approvals: ["approvals", "pending"] as const,
  inbox: ["approvals", "inbox"] as const,
  connectors: ["actions", "connectors"] as const,
  me: ["me"] as const,
};

export const actionCatalogQueryOptions = queryOptions({
  queryKey: actionKeys.catalog,
  queryFn: ({ signal }) => callApi(listActions({ signal }), schemas.ListActionsResponse),
  staleTime: 60_000,
});

export function actionRunsQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: actionKeys.runs(ticketId),
    queryFn: ({ signal }) =>
      callApi(listActionRuns(ticketId, { signal }), schemas.ListActionRunsResponse),
  });
}

export function actionRunQueryOptions(runId: string) {
  return queryOptions({
    queryKey: actionKeys.run(runId),
    queryFn: ({ signal }) => callApi(getActionRun(runId, { signal }), schemas.GetActionRunResponse),
  });
}

export const pendingApprovalsQueryOptions = queryOptions({
  queryKey: actionKeys.approvals,
  queryFn: ({ signal }) =>
    callApi(listApprovals({ pending: true }, { signal }), schemas.ListApprovalsResponse),
});

/** The API's maximum page; a count of this size means "at least". */
export const INBOX_LIMIT = 200;

/**
 * What the caller may decide now, one item per request (`GET /approvals/inbox`). One
 * query for the inbox page, the ticket page's decision panel and the menu count.
 */
export const approvalInboxQueryOptions = queryOptions({
  queryKey: actionKeys.inbox,
  queryFn: ({ signal }) =>
    callApi(
      listApprovalInbox({ limit: INBOX_LIMIT }, { signal }),
      schemas.ListApprovalInboxResponse,
    ),
  staleTime: 30_000,
});

/**
 * The number of requests waiting for the caller's decision, for the menu and the home
 * page, or undefined while loading, on error or when `enabled` is false (no badge then).
 * Pass `enabled` only for roles that can decide something: the inbox is never asked for
 * anyone else (a platform admin's shell calls nothing beyond `/me` and `/queues`).
 */
export function useApprovalInboxCount(enabled = true): number | undefined {
  const inbox = useQuery({ ...approvalInboxQueryOptions, enabled });
  if (!enabled || inbox.data === undefined) return undefined;
  return inbox.data.total ?? inbox.data.items.length;
}

export const connectorsQueryOptions = queryOptions({
  queryKey: actionKeys.connectors,
  queryFn: ({ signal }) => callApi(listConnectors({ signal }), schemas.ListConnectorsResponse),
  staleTime: 5 * 60_000,
});

export const meQueryOptions = queryOptions({
  queryKey: actionKeys.me,
  queryFn: ({ signal }) => callApi(getMe({ signal }), schemas.GetMeResponse),
  staleTime: 60_000,
});

export interface RunRequest {
  ticketId: string;
  actionId: string;
  params: ActionParams;
  dryRun: boolean;
  idempotencyKey: string;
}

export function submitActionRun({ ticketId, ...body }: RunRequest): Promise<ActionRun> {
  return callApi(createActionRun(ticketId, body), schemas.CreateActionRunResponse);
}

export interface DecisionRequest {
  approvalId: string;
  decision: ApprovalDecision;
  note: string;
}

export function submitDecision({ approvalId, ...body }: DecisionRequest): Promise<Approval> {
  return callApi(decideApproval(approvalId, body), schemas.DecideApprovalResponse);
}

/** A suppression's note is one line of plain text (FT-030): line breaks become spaces. */
function oneLineNote(note: string): string {
  return [...note]
    .map((c) => (c.charCodeAt(0) < 0x20 || c.charCodeAt(0) === 0x7f ? " " : c))
    .join("")
    .replace(/ +/g, " ")
    .trim()
    .slice(0, 500);
}

/**
 * A suppression step (FT-030, ADR 0025 S5) with `decideSuppression`, bound to the revision,
 * scope hash and preview hash the card showed: a changed request is refused, never decided.
 */
async function decideSuppressionItem(
  item: ApprovalInboxItem,
  decision: ApprovalDecision,
  note: string,
): Promise<void> {
  const facts = item.suppression;
  if (facts === null || facts === undefined) {
    throw new Error("The inbox item names no suppression");
  }
  const label = item.steps.find((s) => s.step === item.step)?.label;
  await callApi(
    decideSuppression(facts.suppressionId, {
      revision: facts.revision,
      step: label === "soc_lead" ? "soc_lead" : "peer",
      decision,
      scopeSha256: facts.scopeSha256,
      previewSha256: facts.previewSha256,
      note: oneLineNote(note),
    }),
    schemas.DecideSuppressionResponse,
  );
}

/**
 * Decides the caller's step of an inbox item: `decideTicket` for a request ticket,
 * `decideApproval` for an action run or access session (the inbox names the step).
 */
export async function decideInboxItem(
  item: ApprovalInboxItem,
  decision: ApprovalDecision,
  note: string,
): Promise<void> {
  if (item.subjectType === "ticket") {
    await callApi(
      decideTicket(item.ticketId, { decision, noteMd: note }),
      schemas.DecideTicketResponse,
    );
    return;
  }
  if (item.subjectType === "suppression") {
    await decideSuppressionItem(item, decision, note);
    return;
  }
  if (item.approvalId === null || item.approvalId === undefined) {
    throw new Error("The inbox item names no approval step");
  }
  await submitDecision({ approvalId: item.approvalId, decision, note });
}

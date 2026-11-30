import { schemas } from "@vibesoar/contracts-ts";

import { ApiError, callApi, type ResponseSchema } from "../shell/api";

type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

/**
 * API helpers shared by the KN-026 work item views (reports, advisories, findings,
 * exceptions, shifts). Bodies are validated with the generated zod schemas through
 * `callApi`; error bodies are reduced to a vetted code and a few vetted detail fields,
 * never response text (which may be classified, NFR-07).
 */
export type Ticket = Parsed<typeof schemas.GetTicketResponse>;
export type Session = Parsed<typeof schemas.GetMeResponse>;
export type SessionUser = Session["user"];
export type Workflow = Parsed<typeof schemas.ListWorkflowsResponse>[number];
export type AssignmentGroup = Parsed<typeof schemas.ListAssignmentGroupsResponse>[number];

const STATE_RE = /^[a-z][a-z0-9_-]{1,63}$/;
const FIELD_RE = /^[a-z][A-Za-z0-9_]{0,63}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringList(value: unknown, pattern: RegExp): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string" && pattern.test(item));
}

/**
 * An `ApiError` that also carries the vetted details the views explain: the allowed next
 * states of a `409 invalid_transition` and the fields of a `409 approved_exception_locked`.
 */
export class DetailedApiError extends ApiError {
  override name = "DetailedApiError";

  constructor(
    status: number,
    code: string | undefined,
    readonly allowedNextStates: readonly string[],
    readonly fields: readonly string[],
  ) {
    super("http", status, code);
  }
}

/** Reads the error body of a non-2xx response; unknown shapes give empty details. */
export function detailedError(status: number, body: unknown): DetailedApiError {
  const code = isRecord(body) && typeof body.code === "string" ? body.code : undefined;
  const details = isRecord(body) && isRecord(body.details) ? body.details : {};
  return new DetailedApiError(
    status,
    code,
    stringList(details.allowedNextStates, STATE_RE),
    stringList(details.fields, FIELD_RE),
  );
}

/** Like `callApi`, but a non-2xx response throws a `DetailedApiError`. */
export async function callApiDetailed<T>(
  request: Promise<{ data: unknown; status: number }>,
  schema: ResponseSchema<T>,
): Promise<T> {
  const response = await request;
  if (response.status < 200 || response.status >= 300) {
    throw detailedError(response.status, response.data);
  }
  return callApi(Promise.resolve(response), schema);
}

/** The contract error code of a failed call, if any. */
export function errorCode(error: unknown): string | undefined {
  return error instanceof ApiError ? error.code : undefined;
}

export function errorStatus(error: unknown): number | undefined {
  return error instanceof ApiError ? error.status : undefined;
}

/** Roles with `ticket.update` and `ticket.transition` (scope WORK) in vibesoar_policy. */
const WORKING_ROLES: ReadonlySet<string> = new Set([
  "analyst_l1",
  "analyst_l2",
  "incident_responder",
  "soc_lead",
]);

/**
 * Mirrors `can(ticket.update)` / `can(ticket.transition)`: a working role, and the work
 * item is in one of the caller's teams or assigned to them. Unknown (loading, failed)
 * means read only; the API decides anyway.
 */
export function mayWork(user: SessionUser | undefined, ticket: Ticket): boolean {
  if (user === undefined || !user.roles.some((role) => WORKING_ROLES.has(role))) return false;
  return (
    (ticket.assignmentGroupId != null &&
      (user.groupIds ?? []).includes(ticket.assignmentGroupId)) ||
    (ticket.assigneeId != null && ticket.assigneeId === user.id)
  );
}

/** States of the work item's workflow that end it (no further work). */
export function isClosedState(workflows: readonly Workflow[] | undefined, ticket: Ticket): boolean {
  const workflow = workflows?.find((w) => w.ticketTypes.includes(ticket.type));
  return workflow?.closedStates?.includes(ticket.state) === true;
}

export const TICKET_ID_RE = /^(SEC|FW|ACC|SVC)-[A-Z]{3}-[0-9]{4,9}$/;
export const ENTITY_ID_RE = /^[a-z_]+:[^\s/]{1,250}$/;
export const USER_ID_RE = /^[a-z][a-z0-9_.-]{1,63}$/;

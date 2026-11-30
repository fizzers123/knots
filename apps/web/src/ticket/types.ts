import type { schemas } from "@vibesoar/contracts-ts";

/**
 * Types of the API data the ticket view uses, inferred from the generated zod schemas.
 */
type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

export type Ticket = Parsed<typeof schemas.GetTicketResponse>;
export type ContextSection = Parsed<typeof schemas.GetTicketContextResponse>[number];
export type SectionKind = ContextSection["kind"];
export type SectionStatus = ContextSection["status"];
export type Workflow = Parsed<typeof schemas.ListWorkflowsResponse>[number];
export type Priority = NonNullable<Ticket["priority"]>;
export type SlaClock = NonNullable<Ticket["sla"]>[number];
export type ConnectorStatus = Parsed<typeof schemas.ListConnectorsResponse>[number];
export type AssignmentGroup = Parsed<typeof schemas.ListAssignmentGroupsResponse>[number];
export type ReportingObligation = Parsed<typeof schemas.ListReportingObligationsResponse>[number];
export type ReportingRegime = Parsed<typeof schemas.ListReportingRegimesResponse>[number];
export type AccessSession = Parsed<typeof schemas.ListAccessSessionsResponse>[number];
export type ActionDefinition = Parsed<typeof schemas.ListActionsResponse>[number];
export type Me = Parsed<typeof schemas.GetMeResponse>;

/** Context sections in display order (the order of the contract's enum). */
export const SECTION_KINDS = [
  "endpoint",
  "network",
  "email",
  "sandbox",
  "identity_risk",
  "vulnerabilities",
  "access",
] as const satisfies readonly SectionKind[];

export const PRIORITIES = [
  "low",
  "medium",
  "high",
  "critical",
] as const satisfies readonly Priority[];

/** Tabs of the ticket page: an overview plus one per context section. */
export const TAB_IDS = ["overview", ...SECTION_KINDS] as const;
export type TabId = (typeof TAB_IDS)[number];

export function isTabId(value: unknown): value is TabId {
  return typeof value === "string" && (TAB_IDS as readonly string[]).includes(value);
}

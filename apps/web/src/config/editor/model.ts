import { AccessScope, Capability, Role, TicketType } from "@vibesoar/contracts-ts";

import { getValue, readDocument, setValue, type YamlMap, type YamlValue } from "./yaml";

/**
 * What the editor's forms show and change, read from the documents' text (pure,
 * unit-tested). Each edit is one `setValue` on one document, so the result is the YAML a
 * person would write: the line they would change, and nothing else.
 *
 * The matrix shows what a role is granted with `extends` resolved (its own grants last, as
 * the compiler resolves them); an edit always writes the role's own grant. What is reviewed
 * is the compiled value the server computes, never this view (ADR 0017, CF-T3).
 */
export const DOCUMENTS = {
  roles: "roles",
  approvals: "approvals",
  activation: "activation",
  attributes: "attributes",
} as const;
export type DocumentName = (typeof DOCUMENTS)[keyof typeof DOCUMENTS];

export const SCOPES: readonly string[] = Object.values(AccessScope);
export const APPROVER_SCOPES = ["any", "assignment_group", "data_owner"] as const;
export const ROLES: readonly string[] = Object.values(Role);
export const TICKET_TYPES: readonly string[] = Object.values(TicketType);
export const CAPABILITIES: readonly string[] = Object.values(Capability);
export const RISK_CLASSES = ["low", "medium", "high", "critical"] as const;

export type Texts = Readonly<Record<DocumentName, string>>;

/** The documents' path in the content repository. */
export function documentPath(domain: string, name: DocumentName): string {
  return `config/${domain}/${name}.yaml`;
}

/** `config/rbac/roles.yaml` → `roles`, for the domain's four documents only. */
export function documentName(domain: string, path: string): DocumentName | undefined {
  const prefix = `config/${domain}/`;
  if (!path.startsWith(prefix) || !path.endsWith(".yaml")) return undefined;
  const name = path.slice(prefix.length, -".yaml".length);
  return (Object.values(DOCUMENTS) as string[]).includes(name) ? (name as DocumentName) : undefined;
}

function asMap(value: YamlValue | undefined): YamlMap {
  return value !== undefined && typeof value !== "string" && !Array.isArray(value) ? value : {};
}

function asString(value: YamlValue | undefined): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function asStrings(value: YamlValue | undefined): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
}

/** roles.yaml: the role × action matrix and the per-type reads. */
export type GrantTable = "actions" | "readByTicketType";

export interface Grant {
  /** The scope in force for the role, with `extends` resolved; `undefined`: denied. */
  scope: string | undefined;
  /** The role's own grant in the document, if any. */
  own: string | undefined;
  /** The role the grant in force comes from, when it is inherited. */
  from: string | undefined;
}

export interface RolesView {
  roles: string[];
  /** Actions any role grants, in the order of first appearance. */
  actions: string[];
  grant(role: string, table: GrantTable, column: string): Grant;
  extendsOf(role: string): string | undefined;
}

export function rolesView(text: string): RolesView {
  const roles = asMap(readDocument(text).roles);
  const names = Object.keys(roles);
  const actions: string[] = [];
  for (const name of names) {
    for (const action of Object.keys(asMap(asMap(roles[name]).actions))) {
      if (!actions.includes(action)) actions.push(action);
    }
  }
  const extendsOf = (role: string) => asString(asMap(roles[role]).extends);
  const grant = (role: string, table: GrantTable, column: string): Grant => {
    const own = asString(asMap(asMap(roles[role])[table])[column]);
    if (own !== undefined) return { scope: own, own, from: undefined };
    const seen = new Set([role]);
    for (let parent = extendsOf(role); parent !== undefined; parent = extendsOf(parent)) {
      if (seen.has(parent)) break;
      seen.add(parent);
      const inherited = asString(asMap(asMap(roles[parent])[table])[column]);
      if (inherited !== undefined) return { scope: inherited, own: undefined, from: parent };
    }
    return { scope: undefined, own: undefined, from: undefined };
  };
  return { roles: names, actions, grant, extendsOf };
}

/** Set (or with `null` remove) a role's own grant of an action or a per-type read. */
export function setGrant(
  text: string,
  role: string,
  table: GrantTable,
  column: string,
  scope: string | null,
): string {
  return setValue(text, ["roles", role, table, column], scope);
}

/** The schema path the compiler reports for a cell, for example
 * `roles.platform_admin.actions.ticket.read`. */
export function grantPath(role: string, table: GrantTable, column: string): string {
  return `roles.${role}.${table}.${column}`;
}

/** approvals.yaml: the steps per risk class and per request type. */
export interface Step {
  /** A role set of `roleSets` by name, or the roles themselves. */
  roles: string | string[];
  scope: string;
}

export interface StepSubject {
  /** Path in the document, for example `["requests", "firewall_request"]`. */
  path: string[];
  /** One step (`blastRadiusStep`) rather than a list. */
  single: boolean;
}

export interface ApprovalsView {
  roleSets: Record<string, string[]>;
  subjects: StepSubject[];
  steps(subject: StepSubject): Step[];
}

function stepOf(value: YamlValue): Step | undefined {
  const map = asMap(value);
  const roles = map.roles;
  const named = asString(roles);
  const listed = asStrings(roles);
  if (named === undefined && listed.length === 0) return undefined;
  return { roles: named ?? listed, scope: asString(map.scope) ?? "any" };
}

export function approvalsView(text: string): ApprovalsView {
  const document = readDocument(text);
  const roleSets: Record<string, string[]> = {};
  for (const [name, roles] of Object.entries(asMap(document.roleSets))) {
    roleSets[name] = asStrings(roles);
  }
  const subjects: StepSubject[] = [
    ...RISK_CLASSES.map((risk) => ({ path: ["actionRuns", risk], single: false })),
    { path: ["actionRuns", "blastRadiusStep"], single: true },
    ...Object.keys(asMap(document.requests)).map((type) => ({
      path: ["requests", type],
      single: false,
    })),
    { path: ["accessSession"], single: false },
    { path: ["reclassifyDowngrade"], single: false },
  ];
  const steps = (subject: StepSubject): Step[] => {
    const value = getValue(text, subject.path);
    if (value === undefined) return [];
    const items = subject.single ? [value] : Array.isArray(value) ? value : [];
    return items.map(stepOf).filter((s): s is Step => s !== undefined);
  };
  return { roleSets, subjects, steps };
}

function stepValue(step: Step): YamlMap {
  const value: YamlMap = { roles: step.roles };
  if (step.scope !== "any") value.scope = step.scope;
  return value;
}

export function setSteps(text: string, subject: StepSubject, steps: readonly Step[]): string {
  const [first] = steps;
  if (subject.single) {
    if (first === undefined || steps.length !== 1) throw new Error("one step");
    return setValue(text, subject.path, stepValue(first));
  }
  return setValue(text, subject.path, steps.map(stepValue));
}

export function setRoleSet(text: string, name: string, roles: readonly string[]): string {
  return setValue(text, ["roleSets", name], [...roles]);
}

export function stepsPath(subject: StepSubject): string {
  return ["approvals", ...subject.path].join(".");
}

/** attributes.yaml: teams, clearance and need-to-know. */
export interface Team {
  id: string;
  name: string;
  capability: string;
  idpGroups: string[];
}

export interface NeedToKnow {
  topic: string;
  roles: string[];
  grantedToTeams: string[];
}

export interface AttributesView {
  teams: Team[];
  claim: string;
  needToKnow: NeedToKnow[];
}

export function attributesView(text: string): AttributesView {
  const document = readDocument(text);
  const teams = Object.entries(asMap(document.teams)).map(([id, value]) => {
    const team = asMap(value);
    return {
      id,
      name: asString(team.name) ?? id,
      capability: asString(team.capability) ?? "",
      idpGroups: asStrings(team.idpGroups),
    };
  });
  const needToKnow = Object.entries(asMap(document.needToKnow)).map(([topic, value]) => ({
    topic,
    roles: asStrings(asMap(value).roles),
    grantedToTeams: asStrings(asMap(value).grantedToTeams),
  }));
  return { teams, claim: asString(asMap(document.clearance).claim) ?? "", needToKnow };
}

export function setTeam(text: string, team: Team): string {
  return setValue(text, ["teams", team.id], {
    name: team.name,
    capability: team.capability,
    idpGroups: [...team.idpGroups],
  });
}

export function setNeedToKnow(
  text: string,
  topic: string,
  field: "roles" | "grantedToTeams",
  values: readonly string[],
): string {
  return setValue(text, ["needToKnow", topic, field], [...values]);
}

export function setClaim(text: string, claim: string): string {
  return setValue(text, ["clearance", "claim"], claim);
}

/** Sorted like the document's list it replaces: kept order first, then additions. */
export function toggled(values: readonly string[], value: string, on: boolean): string[] {
  if (on) return values.includes(value) ? [...values] : [...values, value];
  return values.filter((v) => v !== value);
}

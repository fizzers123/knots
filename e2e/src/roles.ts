import {
  expect,
  type APIRequestContext,
  type BrowserContext,
  type Locator,
  type Page,
} from "@playwright/test";

import { API_URL, WEB_URL } from "./env";

/** The catalog's role names (apps/web/src/roles/messages.ts). */
export const ROLE_LABELS: Readonly<Record<string, string>> = {
  employee: "Employee",
  analyst_l1: "SOC L1",
  analyst_l2: "SOC L2",
  incident_responder: "Incident responder",
  approver: "Approver",
  soc_lead: "SOC lead",
  auditor: "Auditor",
  platform_admin: "Platform admin",
  hr_case_officer: "HR case officer",
  legal_counsel: "Legal counsel",
};

/**
 * AN-045: a role that needs step-up never opens by default, so the people whose eligible
 * roles all need it start with none; the sign-in helpers switch theirs on with the step-up
 * (`ensureWorkRole`) and keep it as part of the session they hand out.
 *
 * The role each person works in whose eligible roles all need step-up (the realm,
 * infra/keycloak). They sign in with no role active; the helpers activate this one with
 * the step-up right after the sign-in, as a person does, and nothing is loosened. A case
 * role is activated only once the active rbac version configures it.
 */
export const WORK_ROLES: Readonly<Record<string, string>> = {
  msteiner: "approver",
  rhuber: "approver",
  sbrunner: "approver",
  nmarti: "approver",
  abrunold: "approver",
  lschmit: "approver",
  pwagner: "approver",
  auditor1: "auditor",
  admin1: "platform_admin",
  admin2: "platform_admin",
  kzimmermann: "soc_lead",
  hbaer: "hr_case_officer",
  ylang: "legal_counsel",
  mkessler: "legal_counsel",
};

export interface RoleState {
  id: string;
  active: string[];
  eligible: string[];
  /** The role a new session starts with (LV-040 R1; AN-045: never a step-up role). */
  defaultRole: string | null;
  /** The eligible roles the active rbac version configures (they have a rule). */
  configured: string[];
  conflicts: { role: string; conflictsWith: string[] }[];
}

/** Roles that are always active when eligible (vibesoar_policy ALWAYS_ACTIVE). */
const ALWAYS_ACTIVE: readonly string[] = ["employee"];

export async function roleState(request: APIRequestContext): Promise<RoleState> {
  const response = await request.get(`${API_URL}/api/v1/me`);
  if (!response.ok()) throw new Error(`GET /me answered ${response.status()}`);
  const body = (await response.json()) as {
    user?: { id?: string; roles?: string[] };
    eligibleRoles?: string[];
    defaultRole?: string | null;
    roleRules?: { role: string }[];
    conflicts?: { role: string; conflictsWith: string[] }[];
  };
  return {
    id: body.user?.id ?? "",
    active: body.user?.roles ?? [],
    eligible: body.eligibleRoles ?? [],
    defaultRole: body.defaultRole ?? null,
    configured: (body.roleRules ?? []).map((rule) => rule.role),
    conflicts: body.conflicts ?? [],
  };
}

/** The person's work role (AN-045) when the active version lets them activate it. */
export function workRole(state: RoleState): string | undefined {
  const role = WORK_ROLES[state.id];
  return role !== undefined && state.configured.includes(role) ? role : undefined;
}

/**
 * The roles a session of this person has as the helpers hand it out: the default role and
 * `employee` (R1), and for the people of WORK_ROLES their work role (AN-045).
 */
export function signInRoles(state: RoleState): string[] {
  const roles = new Set(state.eligible.filter((role) => ALWAYS_ACTIVE.includes(role)));
  if (state.defaultRole !== null) roles.add(state.defaultRole);
  const work = workRole(state);
  if (work !== undefined) roles.add(work);
  return [...roles].sort();
}

/**
 * FT-003: puts a session back to the roles it signed in with, so no spec inherits a role
 * another spec switched on (pfrei's SOC lead) and none leaves one behind. Ends every other
 * active role through the API (`DELETE /me/roles/{role}`, one audit record each, no
 * step-up). Returns false when the session lacks a role it signed in with (switched off
 * and not on again): only a new sign-in gives it back.
 */
export async function restoreSignInRoles(request: APIRequestContext): Promise<boolean> {
  const state = await roleState(request);
  const wanted = signInRoles(state);
  for (const role of state.active.filter((r) => !wanted.includes(r))) {
    const response = await request.delete(`${API_URL}/api/v1/me/roles/${role}`);
    if (!response.ok()) {
      throw new Error(`ending ${role} of ${state.id}: HTTP ${String(response.status())}`);
    }
  }
  const after = await roleState(request);
  return wanted.every((role) => after.active.includes(role));
}

function label(role: string): string {
  const name = ROLE_LABELS[role];
  if (name === undefined) throw new Error(`no label for role ${role}`);
  return name;
}

/** Active roles of the person that `role` cannot be active with (R3). */
export function blocking(state: RoleState, role: string): string[] {
  const out = new Set<string>();
  for (const c of state.conflicts) {
    if (c.role === role) c.conflictsWith.forEach((other) => out.add(other));
    if (c.conflictsWith.includes(role)) out.add(c.role);
  }
  return [...out].filter((other) => other !== role && state.active.includes(other));
}

async function onApp(page: Page): Promise<void> {
  if (!page.url().startsWith(WEB_URL)) await page.goto("/");
  await expect(page.getByRole("button", { name: "Working as" })).toBeVisible();
}

async function openPanel(page: Page) {
  const button = page.getByRole("button", { name: "Working as" });
  if ((await button.getAttribute("aria-expanded")) !== "true") await button.click();
  const panel = page.getByRole("group", { name: "Your roles" });
  await expect(panel).toBeVisible();
  return panel;
}

/** "Deactivate <role>" in the switcher, then waits until the API no longer lists it. */
export async function deactivateRole(page: Page, role: string): Promise<void> {
  await onApp(page);
  const panel = await openPanel(page);
  await panel.getByRole("button", { name: `Deactivate ${label(role)}` }).click();
  await expect
    .poll(async () => (await roleState(page.request)).active.includes(role), { timeout: 15_000 })
    .toBe(false);
  await page.keyboard.press("Escape");
}

export interface ActivateOptions {
  /** One line, 3 to 200 characters, no client data: it goes into the audit trail. */
  justification: string;
  ticketId?: string;
  /** Answers the identity provider's step-up (password, one-time code). */
  reauthenticate: (page: Page) => Promise<void>;
  /** Deactivate conflicting active roles first (the auditor works alone). */
  endConflicts?: boolean;
}

/** The dialog closes (no step-up needed), asks for the step-up, or shows a refusal. */
async function activationOutcome(
  dialog: Locator,
  confirm: Locator,
): Promise<"stepUp" | "done" | "refused" | "timeout"> {
  const settle = <T extends string>(wait: Promise<void>, value: T) =>
    wait.then(
      () => value,
      () => "timeout" as const,
    );
  return Promise.race([
    settle(confirm.waitFor({ state: "visible", timeout: 20_000 }), "stepUp"),
    settle(dialog.waitFor({ state: "hidden", timeout: 20_000 }), "done"),
    settle(dialog.getByRole("alert").waitFor({ state: "visible", timeout: 20_000 }), "refused"),
  ]);
}

/**
 * Role activation through the web app (LV-041), for the e2e tests and the operators. A
 * KNOTS session starts with the person's default role only (LV-040 R1); a person who needs
 * another eligible role switches it on in the top bar, like a person would: "Working as",
 * "Activate <role>", a justification, Activate, and for a privileged role the step-up
 * ("Confirm sign-in", the IdP's sign-in again), after which the dialog retries by itself:
 * back on the page, it sends the kept entry once and closes. The top bar follows without a
 * reload.
 *
 * Activates `role` through the switcher. Returns whether a step-up happened (the cookie
 * rotated: save the session again).
 */
export async function activateRole(
  page: Page,
  role: string,
  options: ActivateOptions,
): Promise<boolean> {
  const state = await roleState(page.request);
  if (state.active.includes(role)) return false;
  if (!state.eligible.includes(role)) {
    throw new Error(`${state.id} is not eligible for ${role}`);
  }
  await onApp(page);
  const conflicting = blocking(state, role);
  if (conflicting.length > 0) {
    if (options.endConflicts !== true) {
      throw new Error(`${role} conflicts with the active ${conflicting.join(", ")}`);
    }
    for (const other of conflicting) await deactivateRole(page, other);
  }
  const panel = await openPanel(page);
  await panel.getByRole("button", { name: `Activate ${label(role)}` }).click();
  const dialog = page.getByRole("dialog", { name: "Activate a role" });
  await expect(dialog.getByRole("combobox", { name: "Role" })).toHaveValue(role);
  await dialog.getByRole("textbox", { name: "Justification" }).fill(options.justification);
  if (options.ticketId !== undefined) {
    await dialog.getByRole("textbox", { name: "Work item (optional)" }).fill(options.ticketId);
  }
  await dialog.getByRole("button", { name: "Activate" }).click();
  const confirm = dialog.getByRole("link", { name: "Confirm sign-in" });
  let steppedUp = false;
  const outcome = await activationOutcome(dialog, confirm);
  if (outcome === "timeout") throw new Error(`activating ${role}: the dialog did not answer`);
  if (outcome === "refused") {
    throw new Error(
      `activating ${role} was refused: ${await dialog.getByRole("alert").innerText()}`,
    );
  }
  if (outcome === "stepUp") {
    await confirm.click();
    await options.reauthenticate(page);
    await page.waitForURL((url) => url.href.startsWith(WEB_URL), { timeout: 30_000 });
    steppedUp = true;
    await expect(page.getByRole("dialog", { name: "Activate a role" })).toHaveCount(0, {
      timeout: 20_000,
    });
  }
  await expect
    .poll(async () => (await roleState(page.request)).active.includes(role), { timeout: 15_000 })
    .toBe(true);
  await expect(page.getByRole("button", { name: "Working as" })).toBeVisible();
  return steppedUp;
}

/** What the sign-in helpers do about a person's work role (AN-045, AN-053). */
export type WorkRoleStep =
  | { kind: "none" }
  | { kind: "activate"; role: string }
  | { kind: "conflict"; role: string; conflictsWith: string[] };

/**
 * Decided by the active role list only (`GET /me`), never by what the top bar says, so it
 * holds against an older stack too, where every person still starts with their old
 * default role (AN-053): nothing when the person has no work role, the active version
 * does not configure it, or it is on already; `conflict` when an active business role
 * cannot be active with it (R3), and the person then goes on with the role they have;
 * else `activate`.
 */
export function workRoleStep(state: RoleState): WorkRoleStep {
  const role = workRole(state);
  if (role === undefined || state.active.includes(role)) return { kind: "none" };
  const conflictsWith = blocking(state, role);
  if (conflictsWith.length > 0) return { kind: "conflict", role, conflictsWith };
  return { kind: "activate", role };
}

/**
 * AN-055: whether the person has no business role under the active rbac version, decided
 * by the role state alone (`GET /me`): nothing active but the base role (`employee`), and
 * no other eligible role the version configures, so neither the work role nor any other
 * role could be switched on. An eligible role the version configures but that is off (the
 * work role left inactive, a default that did not open) is a business role: `false`.
 * On rbac version 1 the case roles are unconfigured, so hbaer (HR's case officer) and
 * ylang and mkessler (Legal's counsels) have no role at all.
 */
export function noBusinessRole(state: RoleState): boolean {
  const business = (roles: readonly string[]) =>
    roles.filter((role) => !ALWAYS_ACTIVE.includes(role));
  if (business(state.active).length > 0) return false;
  return business(state.eligible).every((role) => !state.configured.includes(role));
}

/**
 * AN-055: how a person's working day of read traffic ends: `read` when they read a page of
 * their sidebar; `nothing_to_read` when they read none and have no business role under the
 * active version (`noBusinessRole`), which the run names and goes on; `no_page` when they
 * read none although they have one, which fails the run.
 */
export type DayVerdict = "read" | "nothing_to_read" | "no_page";

export function dayVerdict(state: RoleState, pages: number): DayVerdict {
  if (pages > 0) return "read";
  return noBusinessRole(state) ? "nothing_to_read" : "no_page";
}

/**
 * AN-045: right after a sign-in, switches on the work role of a person who signs in
 * without it (WORK_ROLES), with the step-up, through the switcher like a person. Returns
 * whether a step-up happened (the cookie rotated: save the session again). Nothing for
 * everyone else, when the role is already on or not configured, or when an active role
 * conflicts with it (`workRoleStep`; no role is ended for it). `10-roles` checks what the
 * top bar says ("Activate a role to work"); this decides by the role list alone.
 */
export async function ensureWorkRole(
  context: BrowserContext,
  reauthenticate: (page: Page) => Promise<void>,
): Promise<boolean> {
  const step = workRoleStep(await roleState(context.request));
  if (step.kind !== "activate") return false;
  const page = await context.newPage();
  try {
    await page.goto("/");
    return await activateRole(page, step.role, {
      justification: `Demo sign-in: works as ${label(step.role)} (e2e and operators)`,
      reauthenticate,
    });
  } finally {
    await page.close();
  }
}

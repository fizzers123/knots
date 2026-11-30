import { schemas } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type JsonBodyType } from "msw";

import type { Session } from "../../home/queries";
import { apiUrl, server } from "../../shell/test/server";
import type { RoleName } from "../model";

/**
 * Sessions and a small stateful role API for the LV-041 tests. The people are the demo's
 * fictional staff (infra/keycloak/README.md); nothing here is real.
 */
export const HOUR = 3_600_000;

type Rule = NonNullable<Session["roleRules"]>[number];

const PRIVILEGED = new Set<RoleName>([
  "approver",
  "incident_responder",
  "soc_lead",
  "auditor",
  "platform_admin",
]);

/** ADR 0029 IR3: the case roles, step-up and alone. */
const CASE_ROLES = new Set<RoleName>(["hr_case_officer", "legal_counsel"]);

export function ruleFor(role: RoleName): Rule {
  if (role === "employee") {
    return {
      role,
      alwaysActive: true,
      stepUpRequired: false,
      defaultDurationMinutes: 480,
      maxDurationMinutes: 480,
    };
  }
  const max = role === "platform_admin" ? 240 : 480;
  return {
    role,
    alwaysActive: false,
    stepUpRequired: PRIVILEGED.has(role),
    ...(PRIVILEGED.has(role) ? { stepUpMaxAgeSeconds: 300 } : {}),
    defaultDurationMinutes: max,
    maxDurationMinutes: max,
  };
}

export interface PersonSpec {
  id: string;
  displayName: string;
  groupIds: string[];
  eligible: RoleName[];
  /** Active roles with the hours they have left (employee: always on). */
  active: Partial<Record<RoleName, number>>;
  stepUpAt?: string | null;
  demoPasswordOnly?: boolean;
  conflicts?: NonNullable<Session["conflicts"]>;
}

const AUDITOR_ALONE = (eligible: RoleName[]): NonNullable<Session["conflicts"]> =>
  eligible.includes("auditor")
    ? [
        {
          role: "auditor" as const,
          rule: "auditor_alone" as const,
          conflictsWith: eligible.filter((r) => r !== "auditor" && r !== "employee"),
        },
      ].filter((conflict) => conflict.conflictsWith.length > 0)
    : [];

/** AN-045: a role that needs step-up (or a case role) is never the default. */
function defaultRoleOf(eligible: readonly RoleName[]): RoleName | null {
  return eligible.find((role) => !PRIVILEGED.has(role) && !CASE_ROLES.has(role)) ?? null;
}

/** A `GET /me` answer, validated with the generated schema like the app does. */
export function session(spec: PersonSpec, now: number = Date.now()): Session {
  const activeRoles = Object.entries(spec.active).map(([role, hours]) =>
    role === "employee"
      ? {
          role: "employee" as const,
          source: "always" as const,
          since: new Date(now - HOUR).toISOString(),
          expiresAt: new Date(now + 7 * HOUR).toISOString(),
        }
      : {
          role: role as RoleName,
          source: "requested" as const,
          since: new Date(now - HOUR).toISOString(),
          expiresAt: new Date(now + (hours ?? 1) * HOUR).toISOString(),
          activationId: "3d6f0a2b-7c1e-4f5a-9b8d-2c4e6a8b0d1f",
        },
  );
  return schemas.GetMeResponse.parse({
    user: {
      id: spec.id,
      displayName: spec.displayName,
      roles: activeRoles.map((active) => active.role),
      groupIds: spec.groupIds,
    },
    expiresAt: new Date(now + 7 * HOUR).toISOString(),
    idleExpiresAt: new Date(now + 0.25 * HOUR).toISOString(),
    stepUpAt: spec.stepUpAt ?? null,
    eligibleRoles: spec.eligible,
    activeRoles,
    defaultRole: defaultRoleOf(spec.eligible),
    conflicts: spec.conflicts ?? AUDITOR_ALONE(spec.eligible),
    roleRules: spec.eligible.map(ruleFor),
    ...(spec.demoPasswordOnly === true ? { demoPasswordOnly: true } : {}),
  });
}

export const PFREI: PersonSpec = {
  id: "pfrei",
  displayName: "P. Frei",
  groupIds: ["soc-l2"],
  eligible: ["analyst_l2", "incident_responder", "soc_lead"],
  active: { analyst_l2: 6.5 },
};

export const MSTEINER: PersonSpec = {
  id: "msteiner",
  displayName: "M. Steiner",
  groupIds: ["network-security"],
  eligible: ["approver", "auditor"],
  active: { approver: 8 },
};

/** AN-045: approver only, as the realm has sbrunner and the DPOs: no role at sign-in. */
export const SBRUNNER: PersonSpec = {
  id: "sbrunner",
  displayName: "S. Brunner",
  groupIds: ["ciso-office"],
  eligible: ["approver"],
  active: {},
};

export const RKELLER: PersonSpec = {
  id: "rkeller",
  displayName: "R. Keller",
  groupIds: ["soc-l2"],
  eligible: ["employee", "analyst_l1", "analyst_l2", "incident_responder"],
  active: { employee: 0, analyst_l2: 6 },
};

export interface RoleApi {
  /** Bodies of every `POST /me/roles`. */
  activations: unknown[];
  /** Roles of every `DELETE /me/roles/{role}`. */
  deactivations: string[];
  /** How often `GET /me` was asked. */
  meCalls: () => number;
  current: () => PersonSpec;
  set: (spec: PersonSpec) => void;
}

export interface RoleApiOptions {
  /** Answer `POST /me/roles` with this refusal instead of activating. */
  refuse?: { status: number; body: JsonBodyType };
  /** Refuse with `step_up_required` while `stepUpAt` is unset. */
  stepUpFirst?: boolean;
}

/** `GET /me`, `POST /me/roles` and `DELETE /me/roles/{role}` against one person's state. */
export function serveRoles(start: PersonSpec, options: RoleApiOptions = {}): RoleApi {
  let spec: PersonSpec = { ...start, active: { ...start.active } };
  let meCalls = 0;
  const activations: unknown[] = [];
  const deactivations: string[] = [];
  server.use(
    http.get(apiUrl("/me"), () => {
      meCalls += 1;
      return HttpResponse.json(session(spec) as JsonBodyType);
    }),
    http.post(apiUrl("/me/roles"), async ({ request }) => {
      const body = (await request.json()) as { role: RoleName; durationMinutes?: number };
      activations.push(body);
      if (options.refuse !== undefined) {
        return HttpResponse.json(options.refuse.body, { status: options.refuse.status });
      }
      if (options.stepUpFirst === true && (spec.stepUpAt ?? null) === null) {
        return HttpResponse.json(
          {
            code: "step_up_required",
            message: "Confirm your sign-in.",
            details: {
              reason: "step_up_required",
              stepUpUrl: "/api/v1/auth/step-up",
              maxAgeSeconds: 300,
            },
          },
          { status: 401 },
        );
      }
      spec = {
        ...spec,
        active: { ...spec.active, [body.role]: (body.durationMinutes ?? 480) / 60 },
      };
      return HttpResponse.json(session(spec) as JsonBodyType);
    }),
    http.delete(apiUrl("/me/roles/:role"), ({ params }) => {
      const role = String(params["role"]);
      deactivations.push(role);
      const active = Object.fromEntries(
        Object.entries(spec.active).filter(([name]) => name !== role),
      );
      spec = { ...spec, active };
      return HttpResponse.json(session(spec) as JsonBodyType);
    }),
  );
  return {
    activations,
    deactivations,
    meCalls: () => meCalls,
    current: () => spec,
    set: (next) => {
      spec = next;
    },
  };
}

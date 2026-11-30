import { http, HttpResponse } from "msw";

import { apiUrl, server } from "../../shell/test/server";

/**
 * Access configuration test data and MSW overrides (CF-030). Everything is synthetic: the
 * demo people of ADR 0017 (admin1 the author, admin2 the promoter, sbrunner the owner,
 * pfrei who gains), made-up commits and hashes, ids and counts only.
 */
type Json = Record<string, unknown>;

export const SHA = {
  v2: "c3499c2729730a7f807efb8676a92dcb6f8a3f8f",
  v3: "0ade7c2cf97f75d009975f4d720d1fa6c19f4897",
};
export const COMPILED = {
  v1: "3".repeat(64),
  v2: "4".repeat(64),
  v3: "7".repeat(64),
};
export const CONTENT = { v1: "1".repeat(64), v2: "2".repeat(64), v3: "8".repeat(64) };
export const IMPACT_SHA = "5".repeat(64);
export const SHADOW_ID = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e43";
export const APPROVAL_ID = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e47";
export const JUSTIFICATION =
  "Insider Risk needs HR need-to-know for its cases (C14), bank change CHG-48290.";

export function version(n: 1 | 2 | 3, fields: Json = {}): Json {
  const base: Record<1 | 2 | 3, Json> = {
    1: {
      id: "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e41",
      origin: "baseline",
      commitSha: null,
      contentSha256: CONTENT.v1,
      compiledSha256: COMPILED.v1,
      status: "in_prod",
      authorId: "vibesoar",
      contributorIds: [],
      committedAt: "2026-11-02T08:00:00Z",
    },
    2: {
      id: "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e42",
      origin: "commit",
      commitSha: SHA.v2,
      contentSha256: CONTENT.v2,
      compiledSha256: COMPILED.v2,
      status: "in_test",
      authorId: "admin1",
      contributorIds: ["admin1"],
      committedAt: "2026-11-02T08:10:00Z",
      deployedBy: "admin1",
      deployedAt: "2026-11-02T09:00:00Z",
      justification: JUSTIFICATION,
      wider: true,
      narrower: false,
    },
    3: {
      id: "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e48",
      origin: "commit",
      commitSha: SHA.v3,
      contentSha256: CONTENT.v3,
      compiledSha256: COMPILED.v3,
      status: "validated",
      authorId: "admin1",
      contributorIds: ["admin1"],
      committedAt: "2026-11-03T08:00:00Z",
    },
  };
  return {
    domain: "rbac",
    version: n,
    schemaVersion: 1,
    syncedAt: "2026-11-03T08:01:00Z",
    ...base[n],
    ...fields,
  };
}

export function detail(n: 1 | 2 | 3, fields: Json = {}, extra: Json = {}): Json {
  const v = version(n, fields);
  return {
    version: v,
    documents: [
      {
        path: "config/rbac/attributes.yaml",
        sha256: "9".repeat(64),
        text: "schemaVersion: 1\nneedToKnow:\n  hr:\n    grantedToTeams: [insider-risk]\n",
      },
    ],
    compiled: v.compiledSha256 == null ? null : { schemaVersion: 1 },
    checks: [
      { kind: "schema", passed: true, checkedAt: "2026-11-02T08:11:00Z" },
      {
        kind: "guardrails",
        passed: true,
        compiledSha256: v.compiledSha256 ?? COMPILED.v2,
        checkedAt: "2026-11-02T08:11:00Z",
      },
    ],
    ...extra,
  };
}

export function domain(fields: Json = {}): Json {
  return {
    domain: "rbac",
    prod: { domain: "rbac", version: 1, status: "in_prod" },
    test: { domain: "rbac", version: 2, commitSha: SHA.v2, status: "in_test" },
    loads: [
      {
        processInstance: "api:knots-api-1:7",
        processKind: "api",
        domain: "rbac",
        version: 1,
        status: "loaded",
        loadedAt: "2026-11-02T08:00:00Z",
        lastSeenAt: "2026-11-03T09:59:00Z",
      },
      {
        processInstance: "worker:knots-worker-1:3",
        processKind: "worker",
        domain: "rbac",
        version: 1,
        status: "loaded",
        loadedAt: "2026-11-02T08:00:00Z",
        lastSeenAt: "2026-11-03T09:59:00Z",
      },
    ],
    processes: 2,
    loadedBy: 2,
    ...fields,
  };
}

export const CHECK_NAMES = [
  "schema",
  "guardrails",
  "access_suite",
  "shadow",
  "impact_reviewed",
  "owner_approval",
  "four_eyes",
  "no_self_escalation",
  "justification",
] as const;

/** The gate of v2 with every check passed, then `failed` (name → refusal) applied. */
export function gate(failed: Partial<Record<(typeof CHECK_NAMES)[number], string>> = {}): Json {
  const checks = CHECK_NAMES.map((name) => {
    const refusal = failed[name];
    const check: Json = { name, passed: refusal === undefined };
    if (refusal !== undefined) check.refusal = refusal;
    if (name === "shadow") {
      Object.assign(check, {
        shadowEvaluationIds: [SHADOW_ID],
        shadowHours: 25,
        shadowDecisions: 1826,
      });
    }
    if (name === "impact_reviewed") check.impactSha256 = IMPACT_SHA;
    if (name === "owner_approval" && refusal === undefined) check.approvalId = APPROVAL_ID;
    if (name === "justification") check.justification = JUSTIFICATION;
    return check;
  });
  return {
    domain: "rbac",
    version: 2,
    commitSha: SHA.v2,
    compiledSha256: COMPILED.v2,
    allowed: Object.keys(failed).length === 0,
    checks,
    evaluatedAt: "2026-11-03T10:00:00Z",
  };
}

export function impact(fields: Json = {}): Json {
  return {
    id: "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e44",
    domain: "rbac",
    version: 2,
    againstVersion: 1,
    directorySyncedAt: "2026-11-02T08:00:00Z",
    computedAt: "2026-11-02T09:00:00Z",
    reportSha256: IMPACT_SHA,
    diff: [DIFF_LINES[2]],
    people: [
      {
        userId: "pfrei",
        roleSet: ["soc_lead"],
        gained: [{ needToKnow: "hr" }],
        readChanges: [
          { ticketType: "incident", classification: "confidential", before: 9, after: 12 },
        ],
      },
    ],
    totals: { peopleGaining: 1, peopleLosing: 0, largestReadChange: 3 },
    wider: true,
    narrower: false,
    ...fields,
  };
}

export const DIFF_LINES: Json[] = [
  {
    area: "action_scope",
    path: "roles.analyst_l1.actions.ticket.comment",
    role: "analyst_l1",
    action: "ticket.comment",
    before: "involved",
    after: "work",
    direction: "narrower",
  },
  {
    area: "type_read",
    path: "roles.analyst_l2.readByTicketType.firewall_request",
    role: "analyst_l2",
    ticketType: "firewall_request",
    before: null,
    after: "global",
    direction: "wider",
  },
  {
    area: "attribute",
    path: "attributes.needToKnow.hr.grantedToTeams",
    before: "[]",
    after: "[insider-risk]",
    direction: "wider",
  },
];

export function diff(fields: Json = {}): Json {
  return {
    domain: "rbac",
    version: 2,
    againstVersion: 1,
    lines: DIFF_LINES,
    text: [
      {
        path: "config/rbac/attributes.yaml",
        unifiedDiff:
          "--- a/config/rbac/attributes.yaml\n+++ b/config/rbac/attributes.yaml\n@@ -3 +3 @@\n-    grantedToTeams: []\n+    grantedToTeams: [insider-risk]\n",
      },
    ],
    ...fields,
  };
}

export function shadowEvaluation(fields: Json = {}): Json {
  return {
    id: SHADOW_ID,
    domain: "rbac",
    version: 2,
    prodVersion: 1,
    status: "completed",
    startedAt: "2026-11-02T09:00:00Z",
    endedAt: "2026-11-03T10:00:00Z",
    counts: { same: 1814, newlyAllowed: 12, newlyDenied: 0 },
    breakdown: [
      {
        role: "soc_lead",
        action: "ueba.hr_read",
        ticketType: null,
        prodReason: "need_to_know",
        candidateReason: "allowed",
        counts: { newlyAllowed: 12 },
      },
    ],
    ...fields,
  };
}

export function testRun(fields: Json = {}): Json {
  return {
    id: "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e45",
    domain: "rbac",
    version: 2,
    environment: "TEST",
    status: "passed",
    compiledSha256: COMPILED.v2,
    suiteSha256: "6".repeat(64),
    requestedBy: "admin1",
    guardrailDecisions: 648074,
    casesTotal: 78,
    casesPassed: 78,
    startedAt: "2026-11-02T09:00:00Z",
    finishedAt: "2026-11-02T09:00:07Z",
    ...fields,
  };
}

export function activation(fields: Json = {}): Json {
  return {
    id: "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e46",
    domain: "rbac",
    version: 1,
    kind: "baseline",
    activatedBy: "vibesoar",
    activatedAt: "2026-11-02T08:00:00Z",
    ...fields,
  };
}

export function asOf(fields: Json = {}): Json {
  return {
    domain: "rbac",
    at: "2026-11-03T10:00:00Z",
    version: 1,
    compiledSha256: COMPILED.v1,
    activation: activation(),
    ...fields,
  };
}

export function evidence(fields: Json = {}): Json {
  return {
    version: version(2, {
      status: "in_prod",
      promotedBy: "admin2",
      promotedAt: "2026-11-03T10:05:00Z",
      restorePrevious: "allowed",
    }),
    diff: diff(),
    checks: (detail(2).checks as Json[] | undefined) ?? [],
    accessTestRuns: [testRun()],
    impact: impact(),
    shadowEvaluations: [shadowEvaluation()],
    approvals: [
      {
        id: APPROVAL_ID,
        subjectType: "config_version",
        subjectId: "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e42",
        step: 1,
        requestedBy: "admin1",
        approverGroupId: "ciso-office",
        approverId: "sbrunner",
        decision: "approve",
        note: "CISO office: Insider Risk needs uebaHr for its cases.",
        decidedAt: "2026-11-03T09:30:00Z",
      },
    ],
    gate: gate(),
    activations: [
      activation({
        id: "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e49",
        version: 2,
        fromVersion: 1,
        kind: "promote",
        activatedBy: "admin2",
        activatedAt: "2026-11-03T10:05:00Z",
      }),
    ],
    loads: [],
    justification: JUSTIFICATION,
    generatedAt: "2026-11-03T11:00:00Z",
    ...fields,
  };
}

export function simulation(fields: Json = {}): Json {
  const access = (internal: number) => ({
    readable: { internal, confidential: 9, cidMasked: 1, cidRevealed: 0 },
    actions: [{ action: "ticket.read", scope: "work" }],
    approvalSteps: [{ kind: "action_run", riskClass: "medium", step: 1 }],
  });
  return {
    userId: "pfrei",
    prodVersion: 1,
    otherVersion: 2,
    eligibleRoles: ["analyst_l2", "soc_lead"],
    roleSets: [["analyst_l2"], ["soc_lead"]],
    conflicts: [],
    stepUpRoles: ["soc_lead"],
    types: [
      { ticketType: "incident", prod: access(4), other: access(6), differs: true },
      { ticketType: "firewall_request", prod: access(2), other: access(2), differs: false },
    ],
    countsOnly: false,
    ...fields,
  };
}

type Answer<T> = T | ((n: number) => T | undefined);

function pick<T>(
  answer: Answer<T> | undefined,
  n: number,
  fallback: (n: number) => T,
): T | undefined {
  if (answer === undefined) return fallback(n);
  return typeof answer === "function" ? (answer as (n: number) => T | undefined)(n) : answer;
}

export interface ServeOptions {
  domains?: Json[];
  versions?: Json[];
  detail?: Answer<Json>;
  gate?: Answer<Json>;
  impact?: Answer<Json>;
  shadow?: Json[];
  testRuns?: Json[];
  diff?: Json;
  evidence?: Json;
  asOf?: Json;
}

const notFound = () => HttpResponse.json({ code: "not_found", message: "x" }, { status: 404 });
const asNumber = (value: unknown): number => Number(value);

export function serveConfig(options: ServeOptions = {}): void {
  server.use(
    http.get(apiUrl("/config/domains"), () => HttpResponse.json(options.domains ?? [domain()])),
    http.get(apiUrl("/config/:domain/versions"), () =>
      HttpResponse.json({
        items: options.versions ?? [version(3), version(2), version(1)],
        nextCursor: null,
      }),
    ),
    http.get(apiUrl("/config/:domain/versions/:version"), ({ params }) => {
      const n = asNumber(params.version);
      const found = pick(options.detail, n, (v) =>
        v >= 1 && v <= 3 ? detail(v as 1 | 2 | 3) : undefined,
      );
      return found === undefined ? notFound() : HttpResponse.json(found);
    }),
    http.get(apiUrl("/config/:domain/versions/:version/diff"), () =>
      HttpResponse.json(options.diff ?? diff()),
    ),
    http.get(apiUrl("/config/:domain/versions/:version/access-test-runs"), () =>
      HttpResponse.json(options.testRuns ?? [testRun()]),
    ),
    http.get(apiUrl("/config/:domain/versions/:version/shadow-evaluation"), () =>
      HttpResponse.json(options.shadow ?? [shadowEvaluation()]),
    ),
    http.get(apiUrl("/config/:domain/versions/:version/impact"), ({ params }) => {
      const found = pick(options.impact, asNumber(params.version), () => impact());
      return found === undefined
        ? HttpResponse.json(
            { code: "conflict", message: "x", details: { reason: "impact_missing" } },
            { status: 409 },
          )
        : HttpResponse.json(found);
    }),
    http.get(apiUrl("/config/:domain/versions/:version/promotion-gate"), ({ params }) => {
      const found = pick(options.gate, asNumber(params.version), () => gate());
      return found === undefined ? notFound() : HttpResponse.json(found);
    }),
    http.get(apiUrl("/config/:domain/versions/:version/evidence"), () =>
      HttpResponse.json(options.evidence ?? evidence()),
    ),
    http.get(apiUrl("/config/:domain/as-of"), () => HttpResponse.json(options.asOf ?? asOf())),
  );
}

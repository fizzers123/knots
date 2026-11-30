import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type HttpHandler, type JsonBodyType } from "msw";

type Json = Record<string, unknown>;

const API = "/api/v1";
const REPORT = (testsRun: number, ranAt: string): Json => ({
  passed: true,
  testsRun,
  testsFailed: 0,
  coveragePercent: 100,
  uncoveredLines: [],
  summary: `${String(testsRun)} passed on synthetic fixtures`,
  ranAt,
});

function hex(seed: string, length: number): string {
  let out = "";
  let value = 0;
  for (let index = 0; out.length < length; index += 1) {
    value = (value * 31 + seed.charCodeAt(index % seed.length) + index) % 4093;
    out += (value % 16).toString(16);
  }
  return out;
}

function version(flowId: string, n: number, fields: Json): Json {
  return {
    version: n,
    commitSha: hex(`${flowId}-${String(n)}-commit`, 40),
    branch: "main",
    notebookSha256: hex(`${flowId}-${String(n)}-notebook`, 64),
    testSha256: hex(`${flowId}-${String(n)}-test`, 64),
    testReport: REPORT(8, "2026-10-27T07:00:00Z"),
    author: "admin1",
    committedAt: "2026-10-27T06:55:00Z",
    environment: "none",
    status: "tested",
    ...fields,
  };
}

const PROMOTED = {
  environment: "PROD",
  status: "in_prod",
  deployedBy: "admin1",
  deployedAt: "2026-10-20T09:10:00Z",
  promotedBy: "admin2",
  promotedAt: "2026-10-20T11:30:00Z",
};
const IN_TEST = {
  environment: "TEST",
  status: "in_test",
  branch: "flow/next",
  deployedBy: "admin1",
  deployedAt: "2026-10-30T07:10:00Z",
};

interface DevFlow extends Json {
  id: string;
  name: string;
  versions: Json[];
  prodVersion: number | null;
  testVersion: number | null;
  rollbackVersion?: number | null;
  /** The first markdown cell of the notebook (its introduction). */
  intro?: { source: string; html: string };
}

const flows: DevFlow[] = [
  {
    id: "defender-xdr-normalise",
    name: "Defender XDR: normalise alerts",
    stage: "normalise",
    layer: "silver",
    sourceId: "defender-xdr",
    description: "Turns raw Defender XDR alerts into signals with entity references.",
    repositoryPath: "flows/defender-xdr-normalise/",
    enabled: true,
    prodVersion: 1,
    testVersion: 2,
    versions: [
      version("defender-xdr-normalise", 1, PROMOTED),
      version("defender-xdr-normalise", 2, { ...IN_TEST, branch: "flow/defender-severity" }),
    ],
  },
  {
    id: "entra-signins-normalise",
    name: "Entra ID: normalise risky sign-ins",
    stage: "normalise",
    layer: "silver",
    sourceId: "entra-id",
    description: "Turns Entra ID risk detections into identity signals.",
    repositoryPath: "flows/entra-signins-normalise/",
    enabled: true,
    prodVersion: 1,
    testVersion: 2,
    versions: [
      version("entra-signins-normalise", 1, PROMOTED),
      version("entra-signins-normalise", 2, { ...IN_TEST, branch: "flow/entra-location" }),
    ],
  },
  {
    id: "fortianalyzer-normalise",
    name: "FortiAnalyzer: normalise traffic logs",
    stage: "normalise",
    layer: "silver",
    sourceId: "fortianalyzer",
    description: "Turns FortiAnalyzer traffic and threat logs into network signals.",
    repositoryPath: "flows/fortianalyzer-normalise/",
    enabled: true,
    prodVersion: 4,
    testVersion: null,
    rollbackVersion: 3,
    versions: [
      version("fortianalyzer-normalise", 3, {
        ...PROMOTED,
        environment: "none",
        status: "retired",
      }),
      version("fortianalyzer-normalise", 4, {
        ...PROMOTED,
        status: "degraded",
        deployedAt: "2026-10-30T06:00:00Z",
        promotedAt: "2026-10-30T07:30:00Z",
        promotedBy: "admin2",
        degradedAt: "2026-10-30T08:00:00Z",
        degradedCanaryRunId: "7e9a1c3e-5b7d-4f9a-8c1e-3b5d7f9a1c3e",
      }),
    ],
  },
];

interface DecisionFlowSpec {
  id: string;
  name: string;
  stage: "detect" | "score" | "assess" | "triage";
  point: string;
  description: string;
  intro: string;
  prod: number | null;
  test: number | null;
}

function decisionFlow(spec: DecisionFlowSpec): DevFlow {
  const versions: Json[] = [];
  const top = Math.max(spec.prod ?? 0, spec.test ?? 0);
  for (let n = 1; n <= top; n += 1) {
    if (n === spec.prod) versions.push(version(spec.id, n, PROMOTED));
    else if (n === spec.test) {
      versions.push(version(spec.id, n, { ...IN_TEST, branch: `flow/${spec.id}-tuning` }));
    } else
      versions.push(version(spec.id, n, { ...PROMOTED, environment: "none", status: "retired" }));
  }
  return {
    id: spec.id,
    name: spec.name,
    stage: spec.stage,
    layer: "gold",
    decisionPoint: spec.point,
    description: spec.description,
    repositoryPath: `flows/${spec.id}/`,
    enabled: true,
    prodVersion: spec.prod,
    testVersion: spec.test,
    versions,
    intro: {
      source: `# ${spec.name}\n\n${spec.intro}`,
      html: `<h1>${spec.name}</h1>\n<p>${spec.intro}</p>`,
    },
  };
}

const DECISION_FLOWS: DecisionFlowSpec[] = [
  {
    id: "simple-ueba",
    name: "KNOTS Simple UEBA",
    stage: "score",
    point: "ueba_user_risk",
    description:
      "Scores each user from off-hours activity, bulk downloads, unusual sign-ins, HR signals and malware on their own device.",
    intro:
      "Weights and the review threshold sit in the parameters cell. HR signals count only for readers with HR need-to-know.",
    prod: 1,
    test: 2,
  },
  {
    id: "simple-firewall-risk",
    name: "KNOTS Simple firewall change risk",
    stage: "assess",
    point: "firewall_change_risk",
    description:
      "Assesses a proposed firewall change against the rule base: overlaps, wider rules, risky services and zones.",
    intro: "The assessment informs the approvers; the four-eyes approval decides.",
    prod: 2,
    test: null,
  },
  {
    id: "simple-firewall-recert",
    name: "KNOTS Simple rule recertification",
    stage: "assess",
    point: "firewall_recertification",
    description:
      "Selects rules for their owner's next recertification campaign: unused, temporary or widened rules.",
    intro: "A rule whose yearly review is due is always selected, whatever the flow says.",
    prod: 1,
    test: null,
  },
  {
    id: "simple-identity-sod",
    name: "KNOTS Simple SoD check",
    stage: "assess",
    point: "identity_sod",
    description:
      "Checks an access request against the segregation of duties matrix and the user's entitlements.",
    intro: "The SoD matrix is a table in the parameters cell; a conflict asks for a reject.",
    prod: 1,
    test: null,
  },
  {
    id: "simple-detection-rules",
    name: "KNOTS Simple detection rules",
    stage: "detect",
    point: "detection_rules",
    description: "Runs the built-in Sigma-style rules over normalised signals.",
    intro: "Each rule names its severity and techniques; the scenarios show which rules fire.",
    prod: 1,
    test: null,
  },
  {
    id: "simple-phishing-triage",
    name: "KNOTS Simple phishing triage",
    stage: "triage",
    point: "phishing_triage",
    description:
      "Gives a verdict on a reported mail from its sender, links, attachments and the mail gateway's findings.",
    intro: "A clean verdict never closes a report on its own: the SOC confirms it.",
    prod: 1,
    test: null,
  },
  {
    id: "simple-vuln-priority",
    name: "KNOTS Simple vulnerability priority",
    stage: "assess",
    point: "vulnerability_priority",
    description:
      "Sets the priority and SLA of a vulnerability from CVSS, known exploitation, exposure and service criticality.",
    intro: "Until this flow is promoted, the SLA rule of the KNOTS default decides.",
    prod: null,
    test: 1,
  },
  {
    id: "simple-sample-score",
    name: "KNOTS Simple sample score",
    stage: "score",
    point: "sample_score",
    description:
      "The sample decision flow of KNOTS Simple: the template of every KNOTS Simple flow.",
    intro: "Copy this folder to start a new decision flow.",
    prod: 1,
    test: null,
  },
];

/** `DECISION_POINTS` in vibesoar_contracts.decisions: capability, stage, record, fallback. */
const POINTS: readonly (readonly [string, string, string, string, string, string])[] = [
  ["ueba_user_risk", "ueba", "score", "score", "knots_default", "KNOTS Simple UEBA"],
  [
    "firewall_change_risk",
    "firewall_policy",
    "assess",
    "assessment",
    "fail_closed",
    "KNOTS Simple Firewall Rule Management",
  ],
  [
    "firewall_recertification",
    "firewall_policy",
    "assess",
    "assessment",
    "knots_default",
    "KNOTS Simple Firewall Rule Management",
  ],
  [
    "identity_sod",
    "identity",
    "assess",
    "assessment",
    "fail_closed",
    "KNOTS Simple Identity Governance",
  ],
  [
    "identity_jml",
    "identity",
    "assess",
    "assessment",
    "fail_closed",
    "KNOTS Simple Identity Governance",
  ],
  [
    "detection_rules",
    "detection",
    "detect",
    "detection",
    "knots_default",
    "KNOTS Simple Detection",
  ],
  [
    "phishing_triage",
    "detection",
    "triage",
    "verdict",
    "fail_closed",
    "KNOTS Simple Phishing Triage",
  ],
  [
    "vulnerability_priority",
    "ticketing",
    "assess",
    "assessment",
    "knots_default",
    "KNOTS Simple Vulnerability Prioritisation",
  ],
  ["sample_score", "ueba", "score", "score", "knots_default", "KNOTS Simple sample score"],
];

function decisionPoints(): Json[] {
  return POINTS.map(([point, capability, stage, record, fallback, simpleName]) => {
    const flow = flows.find((item) => item.decisionPoint === point);
    const prod = flow === undefined ? undefined : findVersion(flow, flow.prodVersion ?? 0);
    return {
      point,
      capability,
      stage,
      record,
      simpleName,
      fallback,
      ...(flow === undefined
        ? {}
        : {
            flowId: flow.id,
            flowName: flow.name,
            enabled: flow.enabled,
            degraded: prod?.status === "degraded",
          }),
      ...(flow !== undefined && prod !== undefined && flow.enabled
        ? { prod: { flowId: flow.id, version: prod.version, commitSha: prod.commitSha } }
        : {}),
    };
  });
}

flows.push(...DECISION_FLOWS.map(decisionFlow));

function findFlow(id: unknown): DevFlow | undefined {
  return flows.find((flow) => flow.id === id);
}

function findVersion(flow: DevFlow, n: number): Json | undefined {
  return flow.versions.find((candidate) => candidate.version === n);
}

function scenario(flowId: string, id: string, name: string, description: string, expect: Json) {
  return {
    id,
    flowId,
    name,
    description,
    path: `flows/${flowId}/scenarios/${id}.yaml`,
    sha256: hex(`${flowId}-${id}`, 64),
    inputs: [
      {
        product: String(findFlow(flowId)?.sourceId ?? "mock-world"),
        kind: "alert",
        payloadRef: `payloads/${id}.json`,
      },
    ],
    expect,
  };
}

const SCENARIOS: Record<string, Json[]> = {
  "defender-xdr-normalise": [
    scenario(
      "defender-xdr-normalise",
      "credential-stealer",
      "Credential stealer on a client",
      "A high Defender alert with device and C2 evidence becomes a high incident for SOC L2.",
      {
        signals: [
          {
            id: "stealer-alert",
            kind: "alert",
            severity: "high",
            entityRefs: ["device:canary-ws-01", "ip:198.51.100.250"],
          },
        ],
        workItem: {
          id: "work-item",
          type: "incident",
          priority: "high",
          assignmentGroupId: "soc-l2",
        },
        contextSections: [
          { id: "endpoint-section", kind: "endpoint" },
          { id: "network-section", kind: "network" },
        ],
        automationRuns: [
          { id: "isolate-dry-run", ruleId: "isolate-critical-edr", outcome: "succeeded" },
        ],
      },
    ),
    scenario(
      "defender-xdr-normalise",
      "informational-only",
      "Informational alert stays a signal",
      "An informational alert is stored as a signal and opens no work item.",
      {
        signals: [{ id: "info-signal", kind: "alert", severity: "informational" }],
        workItem: { id: "no-work-item", none: true },
      },
    ),
  ],
  "entra-signins-normalise": [
    scenario(
      "entra-signins-normalise",
      "impossible-travel",
      "Impossible travel for a staff account",
      "A high risk detection becomes an identity incident for SOC L2.",
      {
        signals: [{ id: "risk-signal", kind: "alert", severity: "high" }],
        workItem: {
          id: "work-item",
          type: "incident",
          priority: "high",
          assignmentGroupId: "soc-l2",
        },
        contextSections: [{ id: "identity-section", kind: "identity_risk" }],
      },
    ),
    scenario(
      "entra-signins-normalise",
      "low-risk-dismissed",
      "A dismissed low risk stays quiet",
      "A low risk detection the IdP dismissed opens no work item.",
      {
        signals: [{ id: "low-signal", kind: "event", severity: "low" }],
        workItem: { id: "none", none: true },
      },
    ),
  ],
};

function run(flow: DevFlow, n: number, scenarioId: string, fields: Json): Json {
  const v = findVersion(flow, n);
  return {
    id: `5a7c9e1b-3d5f-4a7c-9e1b-${hex(`${flow.id}-${scenarioId}`, 12)}`,
    flowId: flow.id,
    version: n,
    commitSha: v?.commitSha,
    scenarioId,
    scenarioSha256: hex(`${flow.id}-${scenarioId}`, 64),
    environment: "TEST",
    status: "passed",
    startedAt: "2026-10-30T07:20:00Z",
    endedAt: "2026-10-30T07:20:41Z",
    startedBy: "admin1",
    ...fields,
  };
}

function scenarioRuns(flow: DevFlow, n: number): Json[] {
  if (n !== flow.testVersion) return [];
  if (flow.id === "defender-xdr-normalise") {
    return [
      run(flow, n, "credential-stealer", {
        status: "failed",
        failures: [
          { expectationId: "work-item", reason: "mismatch", fields: ["priority"] },
          { expectationId: "network-section", reason: "missing", fields: [] },
        ],
      }),
      run(flow, n, "informational-only", {}),
    ];
  }
  return (SCENARIOS[flow.id] ?? []).map((item) => run(flow, n, String(item.id), {}));
}

function shadowRuns(flow: DevFlow, n: number): Json[] {
  if (n !== flow.testVersion || flow.prodVersion === null) return [];
  const v = findVersion(flow, n);
  const changed = flow.id === "defender-xdr-normalise";
  return [
    {
      id: `8c1e3a5f-7b9d-4c1e-8a5f-${hex(`${flow.id}-shadow`, 12)}`,
      flowId: flow.id,
      candidateVersion: n,
      candidateCommitSha: v?.commitSha,
      prodVersion: flow.prodVersion,
      status: "completed",
      startedAt: "2026-10-30T07:25:00Z",
      endedAt: "2026-10-30T08:10:00Z",
      startedBy: "admin1",
      batchesPlanned: 3,
      batches: 3,
      same: changed ? 61 : 48,
      changed: changed ? 4 : 0,
      new: 0,
      missing: changed ? 1 : 0,
      changedFields: changed
        ? [
            { field: "severity", count: 4 },
            { field: "title", count: 1 },
          ]
        : [],
    },
  ];
}

function gate(flow: DevFlow, n: number): Json {
  const v = findVersion(flow, n);
  const scenarios = (SCENARIOS[flow.id] ?? []).map((item) => String(item.id));
  const failed = flow.id === "defender-xdr-normalise" ? ["credential-stealer"] : [];
  const shadow = shadowRuns(flow, n);
  const checks = [
    { name: "unit_test", passed: true },
    { name: "test_run", passed: true },
    failed.length > 0
      ? {
          name: "scenarios",
          passed: false,
          refusal: "scenarios_failed",
          scenarioIdsPassed: scenarios.filter((id) => !failed.includes(id)),
          scenarioIdsFailed: failed,
        }
      : { name: "scenarios", passed: true, scenarioIdsPassed: scenarios },
    {
      name: "shadow",
      passed: true,
      shadowBatches: 3,
      shadowBatchesRequired: 3,
      shadowRunIds: shadow.map((item) => item.id),
    },
    { name: "lint", passed: true, lint: { blocking: 0, warnings: 0, waived: 0, waiverIds: [] } },
    { name: "four_eyes", passed: true },
  ];
  return {
    flowId: flow.id,
    version: n,
    commitSha: v?.commitSha,
    allowed: checks.every((check) => check.passed),
    checks,
    shadowBatchesRequired: 3,
    evaluatedAt: new Date().toISOString(),
  };
}

interface CanaryState {
  flowId?: string;
  automationId?: string;
  name: string;
  failing: boolean;
}

/** Decision flows, one per flow in PROD: their canary checks "decision recorded". */
const decisionFlowCanaries: CanaryState[] = DECISION_FLOWS.filter((spec) => spec.prod !== null).map(
  (spec) => ({
    flowId: spec.id,
    name: spec.name,
    failing: spec.id === "simple-identity-sod",
  }),
);

const canaries: CanaryState[] = [
  {
    flowId: "fortianalyzer-normalise",
    name: "FortiAnalyzer: normalise traffic logs",
    failing: true,
  },
  { flowId: "defender-xdr-normalise", name: "Defender XDR: normalise alerts", failing: false },
  { flowId: "entra-signins-normalise", name: "Entra ID: normalise risky sign-ins", failing: false },
  {
    automationId: "phishing-triage-on-report",
    name: "Phishing triage for reported mails",
    failing: false,
  },
  ...decisionFlowCanaries,
];

/** A decision flow's canary has one step (ADR 0016): `decision_recorded`. */
const DECISION_STEPS = ["decision_recorded"];
const DECISION_FAILURE =
  "Decision for user:canary-sod-1 was a fallback (run_failed), not decided by v1.";

const STEPS = [
  "event_injected",
  "signal_stored",
  "bronze_recorded",
  "work_item_correlated",
  "context_sections",
  "automation_dry_run",
  "bronze_shipped",
  "closed",
];

function canaryRun(canary: CanaryState): Json {
  const flow = findFlow(canary.flowId);
  const decision = flow?.decisionPoint != null;
  const steps = decision ? DECISION_STEPS : STEPS;
  const failedAt = canary.failing ? (decision ? 0 : 2) : -1;
  return {
    id: `7e9a1c3e-5b7d-4f9a-8c1e-${hex(canary.name, 12)}`,
    ...(canary.flowId === undefined
      ? { automationId: canary.automationId }
      : { flowId: canary.flowId, version: flow?.prodVersion ?? 1 }),
    trigger: canary.failing ? "schedule" : "schedule",
    status: canary.failing ? "failed" : "passed",
    startedAt: "2026-10-30T08:15:00Z",
    endedAt: "2026-10-30T08:16:30Z",
    steps: steps.map((name, index) => ({
      name,
      status:
        failedAt === -1 || index < failedAt ? "passed" : index === failedAt ? "failed" : "skipped",
      durationMs: index === failedAt ? 60_000 : 400 + index * 150,
      ...(index === failedAt
        ? {
            message: decision
              ? DECISION_FAILURE
              : "No work item in knots-canary within 60 s; 1 signal stored without correlation.",
          }
        : {}),
    })),
  };
}

function overview(): Json {
  return {
    generatedAt: new Date().toISOString(),
    intervalMinutes: 15,
    items: canaries.map((canary) => {
      const flow = findFlow(canary.flowId);
      const last = canaryRun(canary);
      const degraded =
        flow !== undefined && findVersion(flow, flow.prodVersion ?? 0)?.status === "degraded";
      return {
        subject: canary.flowId === undefined ? "automation" : "flow",
        ...(canary.flowId === undefined
          ? { automationId: canary.automationId }
          : { flowId: canary.flowId, version: flow?.prodVersion ?? 1 }),
        name: canary.name,
        status: canary.failing ? "failing" : "passing",
        lastRunId: last.id,
        lastRunAt: last.startedAt,
        ...(canary.failing
          ? {
              lastFailureAt: "2026-10-30T08:16:30Z",
              lastFailedStep:
                flow?.decisionPoint != null ? "decision_recorded" : "work_item_correlated",
              consecutiveFailures: 2,
            }
          : { consecutiveFailures: 0 }),
        degraded,
        ...(degraded && flow?.rollbackVersion != null
          ? { rollbackVersion: flow.rollbackVersion }
          : {}),
      };
    }),
  };
}

function json(body: JsonBodyType, status = 200) {
  return HttpResponse.json(body, { status });
}

const notFound = () => json({ code: "not_found", message: "Not found" }, 404);

function versionParams(params: Record<string, unknown>) {
  const flow = findFlow(params.flowId);
  const n = Number(params.version);
  return { flow, n, v: flow === undefined ? undefined : findVersion(flow, n) };
}

/** A flow as the API sends it: without the dev-only introduction. */
function publicFlow(flow: DevFlow): Json {
  const rest: Json = { ...flow };
  delete rest.intro;
  return rest;
}

const baseContent = operations["getFlowVersionContent"]?.response as Json;

/**
 * Dev only (`vite dev` with MSW, VITE_API_MOCKS): a realistic state of the content tests
 * and canaries, loaded by `src/shell/devMocks.ts` before the contract fixtures. Never in a
 * production build. Everything is fictional: made-up commits and hashes, demo people.
 *
 * - defender-xdr-normalise: v1 in PROD and passing its canary; v2 in TEST with a FAILED
 *   scenario (work item priority and the endpoint section), so promotion is refused.
 * - entra-signins-normalise: v2 in TEST with every check green, ready for a second admin.
 * - fortianalyzer-normalise: v4 in PROD is DEGRADED (canary failed at "work item
 *   correlated"); "Roll back to v3" works and turns it green.
 * - KNOTS Simple decision flows (SM-021, the capability page): UEBA v1 in PROD with v2
 *   waiting in TEST; firewall risk v2 and recertification v1; identity SoD v1 FAILING its
 *   canary at "decision recorded" (the KNOTS default answered); no JML flow (fails closed);
 *   detection rules and phishing triage v1; vulnerability priority only in TEST (the KNOTS
 *   default decides); the sample score v1.
 *
 * `/flows/decision-points` comes before `/flows/:flowId`, because `decision-points` is also
 * a valid flow id.
 */
export const handlers: readonly HttpHandler[] = [
  http.get(`${API}/flows`, () => json(flows.map(publicFlow) as JsonBodyType)),
  http.get(`${API}/flows/decision-points`, () => json(decisionPoints() as JsonBodyType)),
  http.get(`${API}/flows/:flowId`, ({ params }) => {
    const flow = findFlow(params.flowId);
    return flow === undefined ? notFound() : json(publicFlow(flow) as JsonBodyType);
  }),
  http.get(`${API}/flows/:flowId/versions/:version`, ({ params }) => {
    const { flow, n, v } = versionParams(params);
    if (flow === undefined || v === undefined) return notFound();
    const notebook = baseContent.notebook as Json;
    const cells = (notebook.cells as Json[]).map((cell, index) =>
      index === 0 && flow.intro !== undefined ? { ...cell, ...flow.intro } : cell,
    );
    return json({
      ...baseContent,
      flowId: flow.id,
      version: n,
      commitSha: v.commitSha,
      testSha256: v.testSha256,
      notebook: { ...notebook, cells, notebookSha256: v.notebookSha256 },
    } as JsonBodyType);
  }),
  http.get(`${API}/flows/:flowId/versions/:version/test-report`, ({ params }) => {
    const { v } = versionParams(params);
    return v === undefined ? notFound() : json(v.testReport as JsonBodyType);
  }),
  http.get(`${API}/flows/:flowId/versions/:version/scenarios`, ({ params }) => {
    const { flow } = versionParams(params);
    return flow === undefined ? notFound() : json((SCENARIOS[flow.id] ?? []) as JsonBodyType);
  }),
  http.get(`${API}/flows/:flowId/versions/:version/scenario-runs`, ({ params }) => {
    const { flow, n } = versionParams(params);
    if (flow === undefined) return notFound();
    return json({ items: scenarioRuns(flow, n), nextCursor: null } as JsonBodyType);
  }),
  http.get(`${API}/flows/:flowId/versions/:version/shadow-runs`, ({ params }) => {
    const { flow, n } = versionParams(params);
    if (flow === undefined) return notFound();
    return json({ items: shadowRuns(flow, n), nextCursor: null } as JsonBodyType);
  }),
  http.get(`${API}/flows/:flowId/versions/:version/promotion-gate`, ({ params }) => {
    const { flow, n } = versionParams(params);
    return flow === undefined ? notFound() : json(gate(flow, n) as JsonBodyType);
  }),
  http.post(`${API}/flows/:flowId/rollback`, async ({ params, request }) => {
    const flow = findFlow(params.flowId);
    if (flow === undefined) return notFound();
    const body = (await request.json()) as Json;
    const from = findVersion(flow, Number(body.fromVersion));
    const to = findVersion(flow, Number(body.toVersion));
    if (from?.status !== "degraded") {
      return json({ code: "conflict", message: "x", details: { reason: "not_degraded" } }, 409);
    }
    if (to === undefined || flow.rollbackVersion !== to.version) {
      return json({ code: "conflict", message: "x", details: { reason: "version_mismatch" } }, 409);
    }
    from.status = "retired";
    from.environment = "none";
    to.status = "in_prod";
    to.environment = "PROD";
    to.restoredBy = "admin2";
    to.restoredAt = new Date().toISOString();
    flow.prodVersion = Number(to.version);
    flow.rollbackVersion = null;
    const canary = canaries.find((item) => item.flowId === flow.id);
    if (canary !== undefined) canary.failing = false;
    return json(publicFlow(flow) as JsonBodyType);
  }),
  http.get(`${API}/canary/overview`, () => json(overview() as JsonBodyType)),
  http.get(`${API}/canary/runs`, ({ request }) => {
    const query = new URL(request.url).searchParams;
    const flowId = query.get("flowId");
    const automationId = query.get("automationId");
    const items = canaries
      .filter(
        (canary) =>
          (flowId === null || canary.flowId === flowId) &&
          (automationId === null || canary.automationId === automationId),
      )
      .map(canaryRun);
    return json({ items, nextCursor: null } as JsonBodyType);
  }),
];

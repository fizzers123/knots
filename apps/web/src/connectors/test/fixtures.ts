import { http, HttpResponse, type JsonBodyType } from "msw";

import { apiUrl, requestedUrls, server } from "../../shell/test/server";
import { XDR_COMPILED, XDR_YAML } from "./compiledFixture";
import { serveLegacyMapping } from "../../capabilities/test/legacy";

type Json = Record<string, unknown>;

/**
 * Connector life cycle test data and MSW handlers. Everything is synthetic: the demo
 * admins (admin1, admin2), the SOC lead (pfrei), internal audit (auditor1), the owner
 * approver (sbrunner), made-up commits and hashes, the shipped defender-xdr definition. No
 * secret, no reference value, no record content.
 */
export const XDR = "defender-xdr";
export const MDE = "defender-endpoint";

const hex = (c: string) => c.repeat(64);
export const SHA = {
  v2: "5f0c6a7e1b2d3c4f5a6b7c8d9e0f1a2b3c4d5e6f",
  v3: "6a1d7b8f2c3e4d5a6b7c8d9e0f1a2b3c4d5e6f70",
};
export const CONTENT = { v1: hex("a"), v2: hex("b"), v3: hex("c") };
export const COMPILED = { v1: hex("d"), v2: hex("e"), v3: hex("f") };
export const SHADOW_DONE = "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e05";
export const SHADOW_OLD = "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e06";
export const STOP_ID = "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e09";

export const JUSTIFICATION = "Defender XDR in the native Graph shape (K16), bank change CHG-48291.";

export function definition(fields: Json = {}): Json {
  return {
    connectorId: XDR,
    product: "Microsoft Defender XDR",
    capabilities: ["detection"],
    role: "source",
    prod: { connectorId: XDR, version: 1, status: "in_prod" },
    test: { connectorId: XDR, version: 2, commitSha: SHA.v2, status: "in_test" },
    instanceHost: "mock-world:8090",
    loads: [
      {
        processInstance: "worker:knots-worker-1:3",
        processKind: "worker",
        connectorId: XDR,
        version: 1,
        status: "loaded",
        loadedAt: "2026-11-02T08:00:00Z",
        lastSeenAt: "2026-11-02T09:00:00Z",
      },
    ],
    processes: 3,
    loadedBy: 2,
    ...fields,
  };
}

export const ENDPOINT_DEFINITION: Json = {
  connectorId: MDE,
  product: "Microsoft Defender for Endpoint",
  capabilities: ["detection", "orchestration"],
  role: "both",
  prod: { connectorId: MDE, version: 2, status: "in_prod" },
  processes: 3,
  loadedBy: 3,
};

export function version(n: 1 | 2 | 3, fields: Json = {}): Json {
  const base: Record<1 | 2 | 3, Json> = {
    1: {
      origin: "baseline",
      commitSha: null,
      status: "in_prod",
      authorId: "knots",
      readsChanged: false,
      actionsChanged: false,
      ownerApprovalRequired: false,
      committedAt: "2026-11-02T08:00:00Z",
    },
    2: {
      origin: "commit",
      commitSha: SHA.v2,
      status: "in_test",
      authorId: "admin1",
      contributorIds: ["admin1"],
      readsChanged: true,
      actionsChanged: false,
      ownerApprovalRequired: false,
      committedAt: "2026-11-03T08:00:00Z",
      deployedBy: "admin1",
      deployedAt: "2026-11-03T09:00:00Z",
      justification: JUSTIFICATION,
    },
    3: {
      origin: "commit",
      commitSha: SHA.v3,
      status: "validated",
      authorId: "admin1",
      contributorIds: ["admin1"],
      readsChanged: true,
      actionsChanged: false,
      ownerApprovalRequired: false,
      committedAt: "2026-11-03T10:00:00Z",
    },
  };
  const key = `v${String(n)}` as "v1" | "v2" | "v3";
  return {
    id: `3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e0${String(n)}`,
    connectorId: XDR,
    version: n,
    contentSha256: CONTENT[key],
    compiledSha256: COMPILED[key],
    schemaVersion: 1,
    syncedAt: "2026-11-03T08:01:00Z",
    ...base[n],
    ...fields,
  };
}

export function detail(n: 1 | 2 | 3, fields: Json = {}): Json {
  const yaml =
    n === 1
      ? XDR_YAML
      : XDR_YAML.replace('top: "{{ page.size }}" }', 'top: "{{ page.size }}" } # v2');
  return {
    version: version(n, fields),
    summary: { reads: 3, writes: 0, role: "source" },
    documents: [{ path: `connectors/${XDR}/connector.yaml`, sha256: hex("1"), text: yaml }],
    compiled: XDR_COMPILED,
    checks: [
      { kind: "schema", passed: true, checkedAt: "2026-11-03T08:01:00Z" },
      {
        kind: "guardrails",
        passed: true,
        compiledSha256: COMPILED.v2,
        checkedAt: "2026-11-03T08:01:00Z",
      },
    ],
  };
}

const CHECK_NAMES = [
  "schema",
  "kinds",
  "guardrails",
  "replay",
  "read_purity",
  "scenarios",
  "shadow",
  "dependencies",
  "owner_approval",
  "lint",
  "four_eyes",
  "justification",
] as const;

/** The gate of v2 for `caller`: four-eyes refuses the author (admin1). */
export function gate(caller: string, refusals: Partial<Record<string, string>> = {}): Json {
  const all: Record<string, string | undefined> = {
    four_eyes: caller === "admin1" ? "own_commit" : undefined,
    ...refusals,
  };
  const checks = CHECK_NAMES.map((name) => {
    const refusal = all[name];
    const check: Json = { name, passed: refusal === undefined };
    if (refusal !== undefined) check["refusal"] = refusal;
    if (name === "owner_approval") check["waived"] = true;
    if (name === "shadow") {
      Object.assign(check, {
        shadowRunIds: [SHADOW_DONE],
        shadowPolls: 3,
        shadowPollsRequired: 3,
        shadowMissing: 0,
      });
    }
    if (name === "guardrails" || name === "replay") {
      check["testRunIds"] = ["3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e03"];
    }
    if (name === "justification") check["justification"] = JUSTIFICATION;
    if (name === "lint") check["lint"] = { blocking: 0, warnings: 0, waived: 0, waiverIds: [] };
    return check;
  });
  return {
    connectorId: XDR,
    version: 2,
    commitSha: SHA.v2,
    contentSha256: CONTENT.v2,
    compiledSha256: COMPILED.v2,
    allowed: checks.every((check) => check["passed"] === true),
    checks,
    ownerApprovalRequired: false,
    evaluatedAt: "2026-11-03T10:00:00Z",
  };
}

export const DIFF: Json = {
  connectorId: XDR,
  version: 2,
  againstVersion: 1,
  lines: [
    {
      area: "mapping",
      path: "source.events.record.occurredAt",
      field: "occurredAt",
      before: "/@knots.event/occurredAt",
      after: "/createdDateTime",
      direction: "both",
    },
    {
      area: "limit",
      path: "limits.maxPages",
      before: "200",
      after: "50",
      direction: "narrower",
    },
    {
      area: "request",
      path: "requests.alerts_v2.paging.keep",
      requestName: "alerts_v2",
      before: "since, top",
      after: "since, until, skip, top",
      direction: "wider",
    },
  ],
  text: [
    {
      path: `connectors/${XDR}/connector.yaml`,
      unifiedDiff:
        "@@ -18 +18 @@\n-      occurredAt: /@knots.event/occurredAt\n+      occurredAt: /createdDateTime\n",
    },
  ],
  readsChanged: true,
  actionsChanged: false,
  ownerApprovalRequired: false,
};

export const SHADOW_RUNS: Json[] = [
  {
    id: SHADOW_DONE,
    connectorId: XDR,
    version: 2,
    prodVersion: 1,
    kind: "read",
    status: "completed",
    read: { polls: 3, same: 1260, changed: 4, new: 0, missing: 0, changedFields: ["occurredAt"] },
    startedAt: "2026-11-03T09:00:00Z",
    endedAt: "2026-11-03T10:00:00Z",
  },
];

export const TEST_RUNS: Json[] = [
  {
    id: "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e03",
    connectorId: XDR,
    version: 2,
    environment: "TEST",
    status: "passed",
    compiledSha256: COMPILED.v2,
    requestedBy: "admin1",
    testsTotal: 14,
    testsPassed: 14,
    startedAt: "2026-11-03T08:02:00Z",
    finishedAt: "2026-11-03T08:02:04Z",
  },
];

export const SCENARIO_RUNS: Json[] = [
  {
    id: "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e04",
    connectorId: XDR,
    version: 2,
    commitSha: SHA.v2,
    check: "author_scenario",
    scenarioId: "alerts-since-cursor",
    scenarioSha256: hex("2"),
    requestNames: ["alerts_v2"],
    status: "passed",
    requestedBy: "admin1",
    startedAt: "2026-11-03T09:00:00Z",
    finishedAt: "2026-11-03T09:01:10Z",
  },
  {
    id: "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e07",
    connectorId: XDR,
    version: 2,
    commitSha: SHA.v2,
    check: "error_mapping",
    requestNames: ["alerts_v2"],
    status: "failed",
    failures: [
      { expectationId: "rate-limited", reason: "wrong_error_family", requestName: "alerts_v2" },
    ],
    requestedBy: "admin1",
    startedAt: "2026-11-03T09:00:00Z",
    finishedAt: "2026-11-03T09:01:12Z",
  },
];

export const ACTION_DETAIL: Json = {
  connectorId: MDE,
  version: 2,
  kind: {
    actionId: "endpoint.isolate",
    capability: "orchestration",
    paramsSchema: { type: "object", required: ["deviceIds"] },
    riskFloor: "high",
    blastRadiusCeiling: 5,
    dryRunModes: ["native", "preview"],
    requiresDryRun: true,
    writesPerTarget: 1,
    timeoutCeilingSeconds: 120,
  },
  implementation: "script",
  requestNames: ["machines_by_name", "machine_isolate"],
  scriptPath: `connectors/${MDE}/actions/endpoint_isolate.py`,
  scriptSha256: hex("3"),
  scriptCoveragePercent: 100,
  effectiveRiskClass: "high",
  effectiveBlastRadiusLimit: 5,
  dryRunMode: "preview",
  playbookIds: ["credential-stealer-response"],
  automationRuleIds: [],
  runCounts: [
    { status: "succeeded", count: 4 },
    { status: "rejected", count: 1 },
  ],
  medianDurationMs: 1840,
};

export const SCRIPT_TEXT =
  "def run(ctx):\n    machine = ctx.request('machines_by_name', name=ctx.entity_key)\n";
export const SCRIPT_TEST_TEXT = "def test_isolates_one_machine():\n    assert True\n";

const ENDPOINT_DETAIL: Json = {
  version: {
    id: "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e11",
    connectorId: MDE,
    version: 2,
    origin: "commit",
    commitSha: SHA.v3,
    contentSha256: hex("4"),
    compiledSha256: hex("5"),
    schemaVersion: 1,
    readsChanged: false,
    actionsChanged: true,
    ownerApprovalRequired: true,
    status: "in_prod",
    authorId: "admin1",
    committedAt: "2026-11-01T08:00:00Z",
    syncedAt: "2026-11-01T08:01:00Z",
    deployedBy: "admin1",
    deployedAt: "2026-11-01T09:00:00Z",
    justification: JUSTIFICATION,
    promotedBy: "admin2",
    promotedAt: "2026-11-01T12:00:00Z",
    restorePrevious: "allowed",
  },
  summary: { reads: 3, writes: 1, role: "both" },
  documents: [
    { path: `connectors/${MDE}/connector.yaml`, sha256: hex("6"), text: "schemaVersion: 1\n" },
    { path: `connectors/${MDE}/actions/endpoint_isolate.py`, sha256: hex("3"), text: SCRIPT_TEXT },
    {
      path: `connectors/${MDE}/actions/test_endpoint_isolate.py`,
      sha256: hex("7"),
      text: SCRIPT_TEST_TEXT,
    },
  ],
  compiled: { schemaVersion: 1, id: MDE, requests: {} },
  checks: [],
};

export const EVIDENCE: Json = {
  version: version(2),
  diff: DIFF,
  checks: detail(2)["checks"],
  testRuns: TEST_RUNS,
  scenarioRuns: SCENARIO_RUNS,
  shadowRuns: SHADOW_RUNS,
  approvals: [],
  activations: [],
  loads: [],
  canaryRunIds: [],
  justification: JUSTIFICATION,
  generatedAt: "2026-11-03T11:00:00Z",
};

const json = (body: Json | Json[]) => HttpResponse.json(body as JsonBodyType);

export interface ServeOptions {
  /** Who calls: decides the gate's four-eyes check. */
  caller?: string;
  definitions?: Json[];
  gate?: Json;
}

/** Answers every connectors route the views call. */
export function serveConnectors({
  caller = "admin2",
  definitions,
  gate: gateBody,
}: ServeOptions = {}) {
  serveLegacyMapping();
  server.use(
    http.get(apiUrl("/connectors/definitions"), () =>
      json(definitions ?? [definition(), ENDPOINT_DEFINITION]),
    ),
    http.get(apiUrl(`/connectors/${XDR}/versions`), () =>
      json({ items: [version(3), version(2), version(1)], nextCursor: null }),
    ),
    http.get(apiUrl(`/connectors/${XDR}/versions/:version`), ({ params }) => {
      const n = Number(params["version"]);
      if (n !== 1 && n !== 2 && n !== 3)
        return HttpResponse.json({ code: "not_found", message: "x" }, { status: 404 });
      return json(detail(n));
    }),
    http.get(apiUrl(`/connectors/${MDE}/versions/2`), () => json(ENDPOINT_DETAIL)),
    http.get(apiUrl(`/connectors/${XDR}/versions/:version/diff`), () => json(DIFF)),
    http.get(apiUrl(`/connectors/${XDR}/versions/:version/test-runs`), () => json(TEST_RUNS)),
    http.get(apiUrl(`/connectors/${XDR}/versions/:version/scenario-runs`), () =>
      json(SCENARIO_RUNS),
    ),
    http.get(apiUrl(`/connectors/${XDR}/versions/:version/shadow-runs`), () => json(SHADOW_RUNS)),
    http.get(apiUrl(`/connectors/${XDR}/versions/:version/promotion-gate`), () =>
      json(gateBody ?? gate(caller)),
    ),
    http.get(apiUrl(`/connectors/${XDR}/versions/:version/evidence`), () => json(EVIDENCE)),
    http.get(apiUrl(`/connectors/${MDE}/actions/:actionId`), () => json(ACTION_DETAIL)),
    http.get(apiUrl(`/connectors/${XDR}/as-of`), () =>
      json({
        connectorId: XDR,
        at: "2026-11-02T10:00:00Z",
        version: 1,
        compiledSha256: COMPILED.v1,
        activation: {
          id: "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e08",
          connectorId: XDR,
          version: 1,
          kind: "baseline",
          activatedBy: "knots",
          activatedAt: "2026-11-02T08:00:00Z",
        },
        stopped: false,
      }),
    ),
  );
}

/** The connectors requests made since `since` (index into `requestedUrls`). */
export function connectorRequests(since: number): string[] {
  return requestedUrls
    .slice(since)
    .filter((url) => new URL(url).pathname.startsWith("/api/v1/connectors"));
}

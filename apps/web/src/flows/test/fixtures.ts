import { http, HttpResponse } from "msw";

import { apiUrl, requestedUrls, server } from "../../shell/test/server";
import { serveLegacyMapping } from "../../capabilities/test/legacy";

/** Flows test data and MSW overrides. Everything is synthetic: fictional admins, made-up commits and hashes, no record contents. */
export const FLOW_ID = "defender-xdr-normalise";

export const SHA = {
  v1: "9fceb02d0ae598e95dc970b74767f19372d61af8",
  v2: "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
  v3: "de9f2c7fd25e1b3afad3e85a0bd17d9b100db4b3",
};
export const NOTEBOOK = {
  v1: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
  v2: "ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d",
  v3: "1f2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39e",
};
export const TEST = {
  v1: "e7f6c011776e8db7cd330b54174fd76f7d0216b612387a5ffcfb81e6f0919683",
  v2: "7902699be42c8a8e46fbbb4501726517e86b22c56a189f7625a6da49081b2451",
  v3: "8902699be42c8a8e46fbbb4501726517e86b22c56a189f7625a6da49081b2452",
};

export const FULL_REPORT = {
  passed: true,
  testsRun: 8,
  testsFailed: 0,
  coveragePercent: 100,
  uncoveredLines: [],
  summary: "8 passed in 3.9s on synthetic fixtures",
  ranAt: "2026-10-27T07:00:00Z",
};

export const PARTIAL_REPORT = {
  passed: true,
  testsRun: 4,
  testsFailed: 0,
  coveragePercent: 87.5,
  uncoveredLines: ["cell 4: line 7", "cell 4: line 8"],
  summary: "4 passed",
  ranAt: "2026-10-28T08:05:00Z",
};

export const FAILED_REPORT = {
  passed: false,
  testsRun: 8,
  testsFailed: 2,
  coveragePercent: 100,
  uncoveredLines: [],
  summary: "6 passed, 2 failed",
  ranAt: "2026-10-28T09:00:00Z",
};

type Json = Record<string, unknown>;

export function version(n: 1 | 2 | 3, fields: Json = {}): Json {
  const key = `v${String(n)}` as "v1" | "v2" | "v3";
  const base: Record<1 | 2 | 3, Json> = {
    1: {
      branch: "main",
      testReport: { ...FULL_REPORT, testsRun: 6, ranAt: "2026-10-20T09:02:10Z" },
      author: "sbrunner",
      committedAt: "2026-10-20T08:55:00Z",
      environment: "PROD",
      deployedBy: "sbrunner",
      deployedAt: "2026-10-20T09:10:00Z",
      promotedBy: "admin2",
      promotedAt: "2026-10-20T11:30:00Z",
      status: "in_prod",
    },
    2: {
      branch: "flow/defender-xdr-evidence",
      testReport: FULL_REPORT,
      author: "admin1",
      committedAt: "2026-10-27T06:55:00Z",
      environment: "TEST",
      deployedBy: "admin1",
      deployedAt: "2026-10-27T07:10:00Z",
      promotedBy: null,
      promotedAt: null,
      status: "in_test",
    },
    3: {
      branch: "flow/defender-xdr-evidence",
      testReport: PARTIAL_REPORT,
      author: "admin1",
      committedAt: "2026-10-28T08:00:00Z",
      environment: "none",
      status: "draft",
    },
  };
  return {
    version: n,
    commitSha: SHA[key],
    notebookSha256: NOTEBOOK[key],
    testSha256: TEST[key],
    ...base[n],
    ...fields,
  };
}

export function defenderFlow(fields: Json = {}): Json {
  return {
    id: FLOW_ID,
    name: "Defender XDR: normalise alerts",
    stage: "normalise",
    layer: "silver",
    sourceId: "defender-xdr",
    description: "Turns raw Defender XDR alerts into signals.",
    repositoryPath: `flows/${FLOW_ID}/`,
    enabled: true,
    testVersion: 2,
    prodVersion: 1,
    versions: [version(1), version(2), version(3)],
    ...fields,
  };
}

export const CMDB_FLOW: Json = {
  id: "cmdb-enrich-hosts",
  name: "Enrich hosts from the CMDB",
  stage: "enrich",
  layer: "gold",
  sourceId: "servicenow-cmdb",
  description: "",
  repositoryPath: "flows/cmdb-enrich-hosts/",
  enabled: false,
  testVersion: null,
  prodVersion: null,
  versions: [],
};

export const ROUTE_FLOW: Json = {
  id: "route-by-service",
  name: "Route signals by service",
  stage: "route",
  layer: "gold",
  sourceId: null,
  repositoryPath: "flows/route-by-service/",
  enabled: true,
  testVersion: null,
  prodVersion: null,
  versions: [],
};

export function run(fields: Json = {}): Json {
  return {
    id: "c1e3a5f7-9b1d-4f3a-8c5e-7a9b1d3f5e7a",
    flowId: FLOW_ID,
    version: 1,
    environment: "PROD",
    startedAt: "2026-10-27T07:38:30Z",
    endedAt: "2026-10-27T07:38:32.100Z",
    status: "succeeded",
    inputCount: 412,
    outputCount: 409,
    rejectedCount: 3,
    errorSummary: "3 x schema: device id missing",
    ...fields,
  };
}

export interface ContentFields {
  version?: number;
  cells?: Json[];
  commitSha?: string;
  notebookSha256?: string;
  testSha256?: string;
  testSource?: string;
}

export function content(fields: ContentFields = {}): Json {
  return {
    flowId: FLOW_ID,
    version: fields.version ?? 2,
    notebook: {
      notebookSha256: fields.notebookSha256 ?? NOTEBOOK.v2,
      cells: fields.cells ?? [
        {
          index: 0,
          cellType: "markdown",
          source: "# Normalise",
          html: "<h1>Normalise</h1><p>Turns <strong>alerts</strong> into signals.</p>",
        },
        {
          index: 1,
          cellType: "code",
          source: "for item in knots.batch():\n    knots.emit_signal(to_signal(item))",
          outputs: [{ kind: "text", text: "17 signals emitted, 1 rejected" }],
        },
      ],
    },
    commitSha: fields.commitSha ?? SHA.v2,
    testSha256: fields.testSha256 ?? TEST.v2,
    testSource:
      fields.testSource ?? "def test_flow(run_flow):\n    assert run_flow('alerts.json').ok\n",
  };
}

export const SHADOW_ID = {
  a: "8c1e3a5f-7b9d-4c1e-8a5f-7b9d1c3e5a7f",
  b: "9d2f4b6a-8c0e-4d2f-9b6a-8c0e2d4f6b8a",
  old: "1a3c5e7a-9b1d-4f3a-8c5e-7a9b1d3f5e7c",
};

export const SCENARIOS: Json[] = [
  {
    id: "credential-stealer",
    flowId: FLOW_ID,
    name: "Credential stealer on a client",
    description: "A high Defender alert with device and C2 evidence becomes an incident.",
    path: `flows/${FLOW_ID}/scenarios/credential-stealer.yaml`,
    sha256: TEST.v2,
    inputs: [
      { product: "defender-xdr", kind: "alert", payloadRef: "payloads/credential-stealer.json" },
    ],
    expect: {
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
      contextSections: [{ id: "endpoint-section", kind: "endpoint" }],
      automationRuns: [
        { id: "isolate-dry-run", ruleId: "isolate-critical-edr", outcome: "succeeded" },
      ],
    },
  },
  {
    id: "informational-only",
    flowId: FLOW_ID,
    name: "Informational alert stays a signal",
    path: `flows/${FLOW_ID}/scenarios/informational-only.yaml`,
    sha256: NOTEBOOK.v2,
    inputs: [{ product: "defender-xdr", kind: "alert", payloadRef: "payloads/informational.json" }],
    expect: {
      signals: [{ id: "info-signal", kind: "alert", severity: "informational" }],
      workItem: { id: "no-work-item", none: true },
    },
  },
];

let runCounter = 0;

/** A finished TEST scenario run of v2's commit; `status: running` leaves it open. */
export function scenarioRun(scenarioId: string, fields: Json = {}): Json {
  runCounter += 1;
  const id = `5a7c9e1b-3d5f-4a7c-9e1b-${String(runCounter).padStart(12, "0")}`;
  const status = (fields.status as string | undefined) ?? "passed";
  return {
    id,
    flowId: FLOW_ID,
    version: 2,
    commitSha: SHA.v2,
    scenarioId,
    scenarioSha256: TEST.v2,
    environment: "TEST",
    status,
    startedAt: "2026-10-27T08:05:00Z",
    endedAt: status === "running" ? null : "2026-10-27T08:05:40Z",
    startedBy: "admin1",
    ...fields,
  };
}

export function shadowRun(fields: Json = {}): Json {
  return {
    id: SHADOW_ID.a,
    flowId: FLOW_ID,
    candidateVersion: 2,
    candidateCommitSha: SHA.v2,
    prodVersion: 1,
    status: "completed",
    startedAt: "2026-10-27T08:05:00Z",
    endedAt: "2026-10-27T09:30:00Z",
    startedBy: "admin1",
    batchesPlanned: 3,
    batches: 3,
    same: 52,
    changed: 2,
    new: 0,
    missing: 0,
    changedFields: [{ field: "severity", count: 2 }],
    ...fields,
  };
}

export type CheckFields = Record<string, unknown>;

/** The promotion gate of v2; each check passes unless `failed` gives its fields. */
export function gate(failed: Partial<Record<string, CheckFields>> = {}): Json {
  const base: Record<string, CheckFields> = {
    unit_test: {},
    test_run: {},
    scenarios: { scenarioIdsPassed: ["credential-stealer", "informational-only"] },
    shadow: { shadowBatches: 3, shadowBatchesRequired: 3, shadowRunIds: [SHADOW_ID.a] },
    lint: { lint: { blocking: 0, warnings: 0, waived: 0, waiverIds: [] } },
    four_eyes: {},
  };
  const checks = Object.entries(base).map(([name, fields]) => {
    const override = failed[name];
    return override === undefined
      ? { name, passed: true, ...fields }
      : { name, passed: false, ...fields, ...override };
  });
  return {
    flowId: FLOW_ID,
    version: 2,
    commitSha: SHA.v2,
    allowed: checks.every((check) => check.passed),
    checks,
    shadowBatchesRequired: 3,
    evaluatedAt: "2026-10-27T09:31:00Z",
  };
}

export interface ServeOptions {
  flows?: Json[];
  flow?: Json;
  content?: (version: number) => Json;
  report?: (version: number) => Json | undefined;
  runs?: Json[];
  scenarios?: Json[];
  scenarioRuns?: Json[];
  shadowRuns?: Json[];
  gate?: Json | ((version: number) => Json | undefined);
}

/** Answers every flows read; returns the URLs of flows requests. */
export function serveFlows(options: ServeOptions = {}): void {
  serveLegacyMapping();
  const flow = options.flow ?? defenderFlow();
  const flows = options.flows ?? [flow, CMDB_FLOW, ROUTE_FLOW];
  server.use(
    http.get(apiUrl("/flows"), () => HttpResponse.json(flows)),
    http.get(apiUrl("/flows/:flowId"), ({ params }) => {
      const found = flows.find((candidate) => candidate.id === params.flowId);
      return found === undefined
        ? HttpResponse.json({ code: "not_found", message: "x" }, { status: 404 })
        : HttpResponse.json(found);
    }),
    http.get(apiUrl("/flows/:flowId/versions/:version"), ({ params }) =>
      HttpResponse.json((options.content ?? (() => content()))(Number(params.version))),
    ),
    http.get(apiUrl("/flows/:flowId/versions/:version/test-report"), ({ params }) => {
      const n = Number(params.version);
      const fromFlow = (flow.versions as Json[] | undefined)?.find((v) => v.version === n);
      const report = options.report?.(n) ?? fromFlow?.testReport;
      return report == null
        ? HttpResponse.json({ code: "test_not_run", message: "x" }, { status: 409 })
        : HttpResponse.json(report);
    }),
    http.get(apiUrl("/flows/:flowId/runs"), ({ request }) => {
      const env = new URL(request.url).searchParams.get("environment");
      const items = (
        options.runs ?? [
          run(),
          run({
            id: "d1e3a5f7-9b1d-4f3a-8c5e-7a9b1d3f5e7b",
            environment: "TEST",
            version: 2,
            inputCount: 3,
            outputCount: 2,
            rejectedCount: 1,
          }),
        ]
      ).filter((item) => env === null || item.environment === env);
      return HttpResponse.json({ items, nextCursor: null });
    }),
    http.get(apiUrl("/flows/:flowId/versions/:version/scenarios"), () =>
      HttpResponse.json(options.scenarios ?? SCENARIOS),
    ),
    http.get(apiUrl("/flows/:flowId/versions/:version/scenario-runs"), () =>
      HttpResponse.json({
        items: options.scenarioRuns ?? [
          scenarioRun("credential-stealer"),
          scenarioRun("informational-only"),
        ],
        nextCursor: null,
      }),
    ),
    http.get(apiUrl("/flows/:flowId/versions/:version/shadow-runs"), () =>
      HttpResponse.json({ items: options.shadowRuns ?? [shadowRun()], nextCursor: null }),
    ),
    http.get(apiUrl("/flows/:flowId/versions/:version/promotion-gate"), ({ params }) => {
      const answer =
        typeof options.gate === "function"
          ? options.gate(Number(params.version))
          : (options.gate ?? gate());
      return answer === undefined
        ? HttpResponse.json({ code: "conflict", message: "x" }, { status: 409 })
        : HttpResponse.json(answer);
    }),
  );
}

/** URLs of flows API requests made so far in this test. */
export function flowsRequests(since: number): string[] {
  return requestedUrls.slice(since).filter((url) => url.includes("/api/v1/flows"));
}

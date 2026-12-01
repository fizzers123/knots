import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import { expect, test, type Browser, type Page } from "@playwright/test";

import { signIn } from "../operators/session";
import { answerKeycloak } from "../src/auth";
import { uvRun } from "../src/cli";
import {
  type Cell,
  FLOWS_REPO,
  cellLines,
  cellText,
  commitAsAdmin1,
  commitWithSubject,
  pushContent,
} from "../src/content";
import { XDR_SILVER, notebookPage, pageClient } from "../src/notebooks";
import { checklistOf, deployInUi, promoteInUi } from "../src/notebookUi";
import { cast, saveSession } from "../src/people";
import { activateRole } from "../src/roles";
import { changesWorld } from "../src/world";

const people = cast();
changesWorld(
  "detection/silver-defender-xdr: admin1's recorded-shadow candidate promoted to PROD by admin2",
  "the lakehouse backend activated, then deactivated",
  "a reprocess of the probe alerts, approved by pfrei",
);
let sbrunnerPage: Page | undefined;
test.afterAll(async () => {
  await sbrunnerPage?.context().close();
  await people.close();
});

const XDR = "defender-xdr";
const INCIDENT = "SEC-INC-48213";
const BACKEND = "databricks";
/** The incident's Defender alert (Defender for Office 365, the phishing mail). */
const DEFENDER_SOURCE = "defender-office";
/** Sources at `cid` (ADR 0019 3.3): never shipped to an external backend (LG8). */
const CID_SOURCES = ["dlp-gateway", "report-phishing"];
const MINUTE = 60_000;
const PROBES = 3;
const CANDIDATE = "defender-xdr: name the recorded shadow in the flow (LY-040 e2e)";

const UPLOAD_NOTE = "LY-040 e2e: the mock world's model of the lakehouse.";
const OWNER_JUSTIFICATION =
  "CISO office: the outsourcing assessment OA-2026-17 covers the analytical copy of " +
  "non-CID alerts in Switzerland North (LY-040 e2e, mock world only).";
const ACTIVATION_JUSTIFICATION =
  "Activation of the lakehouse copy after OA-2026-17 and the owner approval of the CISO " +
  "office (LY-040 e2e, mock world only).";
const REPROCESS_JUSTIFICATION =
  "Defender XDR alerts rejected by the previous PROD version are sent through the current " +
  "one (LY-040 e2e).";
const DEACTIVATION_REASON = "LY-040 e2e: the demonstration of the lakehouse copy is over.";

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type JsonObject = { [key: string]: Json };

function obj(value: Json | undefined): JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? value : {};
}

function list(value: Json | undefined): Json[] {
  if (Array.isArray(value)) return value;
  const items = obj(value)["items"];
  return Array.isArray(items) ? items : [];
}

function str(value: Json | undefined): string {
  return typeof value === "string" ? value : "";
}

function num(value: Json | undefined): number {
  return typeof value === "number" ? value : 0;
}

function main(page: Page) {
  return page.getByRole("main");
}

async function api(page: Page, path: string): Promise<Json> {
  const response = await page.request.get(`/api/v1${path}`);
  expect(response.ok(), `GET ${path}: HTTP ${String(response.status())}`).toBe(true);
  return (await response.json()) as Json;
}

async function post(page: Page, path: string, data: JsonObject): Promise<Json> {
  const response = await page.request.post(`/api/v1${path}`, { data });
  const body = await response.text();
  expect(response.ok(), `POST ${path}: HTTP ${String(response.status())} ${body}`).toBe(true);
  return JSON.parse(body) as Json;
}

/** sbrunner (CISO office) is not one of the suite's demo users: the operators' sign-in. */
async function sbrunner(browser: Browser): Promise<Page> {
  if (sbrunnerPage === undefined) {
    const context = await signIn(browser, "sbrunner");
    sbrunnerPage = await context.newPage();
  }
  return sbrunnerPage;
}

/** pfrei with the SOC lead role switched on (LV-041: a step-up). */
async function pfreiAsLead(browser: Browser): Promise<Page> {
  const person = await people.get(browser, "pfrei");
  const steppedUp = await activateRole(person.page, "soc_lead", {
    justification: "LY-040 e2e: deciding a reprocess request as SOC lead",
    reauthenticate: (p) => answerKeycloak(p, "pfrei"),
  });
  if (steppedUp) await saveSession(person.context, "pfrei");
  return person.page;
}

/** Audit records of one action, newest first (an auditor's read). */
async function records(page: Page, action: string): Promise<JsonObject[]> {
  return list(await api(page, `/audit/records?action=${action}&limit=200`)).map(obj);
}

function payload(record: JsonObject): JsonObject {
  return obj(obj(record["details"])["payload"]);
}

async function layers(page: Page): Promise<JsonObject> {
  return obj(await api(page, "/layers"));
}

function sourceCounts(status: JsonObject, sourceId: string): JsonObject {
  return (
    list(status["sources"])
      .map(obj)
      .find((s) => str(s["sourceId"]) === sourceId) ?? {}
  );
}

/** The external backend; `{}` before its first conformance report (the API knows none). */
async function backend(page: Page): Promise<JsonObject> {
  const response = await page.request.get(`/api/v1/layers/backends/${BACKEND}`);
  if (response.status() === 404) return {};
  expect(response.ok(), `GET backend: HTTP ${String(response.status())}`).toBe(true);
  return (await response.json()) as JsonObject;
}

/**
 * The worker container: what an operator runs there. The suite needs the live reset
 * (docs/runbook.md 2.1) on an isolated stack whose worker runs the image variant
 * `<tag>-lakehouse` (docs/runbook.md, "Layers"), and the worker container's name in
 * E2E_WORKER_CONTAINER (default `${COMPOSE_PROJECT_NAME}-worker-1`): the conformance run,
 * the probe alerts and the lakehouse read run inside the worker, with the deployment's own
 * configuration and secrets, as an operator would run them. Never the developer's stack
 * outside CI (the CI job's throwaway stack has that name).
 */
const DEVELOPER_PROJECT = "knots";

/** The developer's project before OS-014, until its owner moves it (scripts/knots_move/move.sh). */
const LEGACY_DEVELOPER_PROJECT = "vibesoar";

/**
 * Whether `name` is the developer's worker under either project name: any container of the
 * legacy project, or `knots-worker-<n>` (an isolated stack's project has its own name, such
 * as `knots-e2e` or `knots-an-2`).
 */
function isTheDevelopersWorker(name: string): boolean {
  const developers = new RegExp(`^${DEVELOPER_PROJECT}[-_]worker[-_]\\d+$`);
  return name.startsWith(`${LEGACY_DEVELOPER_PROJECT}-`) || developers.test(name);
}

function workerContainer(): string {
  const ci = process.env["CI"] === "true";
  const project = process.env["COMPOSE_PROJECT_NAME"] ?? (ci ? DEVELOPER_PROJECT : "");
  const name = process.env["E2E_WORKER_CONTAINER"] ?? (project === "" ? "" : `${project}-worker-1`);
  if (!/^[a-z0-9][a-z0-9_.-]*$/.test(name)) {
    throw new Error("set E2E_WORKER_CONTAINER (or COMPOSE_PROJECT_NAME) to the stack's worker");
  }
  const isTheDevelopersStack = isTheDevelopersWorker(name) && !ci;
  if (isTheDevelopersStack) {
    throw new Error("the developer's stack is never used; set E2E_WORKER_CONTAINER");
  }
  return name;
}

/** Runs a Python program in the worker container; returns the lines with `marker`. */
function inWorker(
  program: string,
  marker: string,
  env: Readonly<Record<string, string>> = {},
  timeout = 10 * MINUTE,
): string[] {
  const flags = Object.entries(env).flatMap(([key, value]) => ["-e", `${key}=${value}`]);
  const done = spawnSync("docker", ["exec", "-i", ...flags, workerContainer(), "python", "-"], {
    input: program,
    encoding: "utf8",
    timeout,
    maxBuffer: 64 * 1024 * 1024,
  });
  expect(done.status, `the worker program: ${done.stderr.slice(-800)}`).toBe(0);
  return done.stdout
    .split("\n")
    .filter((line) => line.startsWith(`${marker} `))
    .map((line) => line.slice(marker.length + 1));
}

/** The mock world's modelled jobs, the demo's stand-in for the bank's Lakeflow jobs. */
const MOCK_JOBS = String.raw`
import json, os
from pathlib import Path
import httpx

MOCK = os.environ.get("VIBESOAR_MOCK_WORLD_URL", "http://mock-world:8010").rstrip("/")
ADMIN = Path(os.environ.get(
    "VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE",
    "/run/vibesoar/mock-world-admin/mock-world-admin.json",
))


def admin_headers():
    token = json.loads(ADMIN.read_text())["mock-world/admin-token"]
    return {"Authorization": "Bearer " + token}


async def run_jobs(purge_before=None):
    async with httpx.AsyncClient(base_url=MOCK, headers=admin_headers(), timeout=60) as http:
        ran = await http.post("/_world/prod/lakehouse/jobs/knots-bronze-ingest/run", json={})
        ran.raise_for_status()
        if purge_before is not None:
            body = {"before": purge_before.isoformat()}
            ran = await http.post("/_world/prod/lakehouse/jobs/knots-retention/run", json=body)
            ran.raise_for_status()
`;

/** `vs-layers conformance --backend databricks` with the worker's own adapter. */
const CONFORMANCE = String.raw`${MOCK_JOBS}
import sys
from vibesoar_layers import cli
from vibesoar_layers_databricks.adapter import DatabricksAdapter

OUT = "/tmp/ly040-conformance-report.json"


class MockWorldJobs:
    def __init__(self, recorder):
        del recorder

    async def __call__(self, purge_before=None):
        await run_jobs(purge_before)


adapter = DatabricksAdapter(settle=MockWorldJobs)
code = cli.main(
    ["conformance", "--backend", "databricks", "--environment", "deployment", "--output", OUT],
    adapters=lambda backend: adapter if backend == "databricks" else None,
)
report = json.loads(Path(OUT).read_text())
Path(OUT).unlink()
print("LY040-INSTANCE " + str(adapter.configuration()["instanceId"]))
print("LY040-REPORT " + json.dumps(report, separators=(",", ":")))
sys.exit(code)
`;

/** Synthetic records in PROD's Defender XDR that the flow rejects (no severity, no time). */
const PROBE_ALERTS = String.raw`${MOCK_JOBS}
import time
count = int(os.environ["LY040_PROBES"])
with httpx.Client(base_url=MOCK, headers=admin_headers(), timeout=30) as http:
    for i in range(count):
        body = {"events": [{"product": "defender-xdr", "kind": "alert",
                            "payload": {"title": "KNOTS e2e reprocess probe (synthetic)"}}]}
        http.post("/_world/prod/inject", json=body).raise_for_status()
        time.sleep(6)
print("LY040-PROBES " + str(count))
`;

/** What the lakehouse holds of some ids, read with the shipper's own statement. */
const LAKEHOUSE_HELD = String.raw`${MOCK_JOBS}
import asyncio
from vibesoar_layers_databricks.adapter import DatabricksAdapter
from vibesoar_layers_databricks.statements import HELD


async def held():
    await run_jobs()
    rows = await DatabricksAdapter().client().execute(HELD, {"ids": os.environ["LY040_IDS"]})
    print("LY040-HELD " + json.dumps([[str(c) for c in row] for row in rows]))

asyncio.run(held())
`;

/**
 * The content repository, admin1's commit as the demo's terminal. admin1's candidate: one comment in the Silver notebook's code, so the candidate behaves
 * exactly as PROD and the recorded shadow run finds every record the same. Committed once,
 * then fetched into the stack's content repository (NB-060).
 */
function commitCandidate(): string {
  const found = commitWithSubject(CANDIDATE);
  if (found !== undefined) {
    pushContent();
    return found;
  }
  const file = "capabilities/detection/silver/silver-defender-xdr.ipynb";
  const path = resolve(FLOWS_REPO, file);
  const notebook = JSON.parse(readFileSync(path, "utf8")) as { cells: Cell[] };
  const code = notebook.cells.find(
    (c) => c.cell_type === "code" && cellText(c).includes("import knots"),
  );
  if (code === undefined) throw new Error(`${file} has no cell that imports knots`);
  code.source = cellLines(
    `# Replayed on recorded Bronze batches before its promotion (LY-040).\n${cellText(code)}`,
  );
  writeFileSync(path, `${JSON.stringify(notebook, null, 1)}\n`);
  const sha = commitAsAdmin1(CANDIDATE, [file]);
  pushContent();
  return sha;
}

interface Version {
  version: number;
  commitSha: string;
  status: string;
}

async function flowVersions(page: Page): Promise<Version[]> {
  const flow = obj(await api(page, `/flows/${XDR}`));
  return list(flow["versions"]).map((v) => {
    const o = obj(v);
    return { version: num(o["version"]), commitSha: str(o["commitSha"]), status: str(o["status"]) };
  });
}

async function prodVersion(page: Page): Promise<number> {
  return (await flowVersions(page)).find((v) => v.status === "in_prod")?.version ?? 0;
}

/** The Silver notebook's page on one version (NB-070: the flow's version page moved). */
async function openVersion(page: Page, version: number): Promise<void> {
  await page.goto(notebookPage(XDR_SILVER, version));
  await expect(main(page).getByRole("heading", { level: 1 })).toContainText(
    `version ${String(version)}`,
  );
}

/**
 * The state shared by the steps (each step says which earlier one it needs).
 *
 * Bronze, Silver and Gold and the optional lakehouse backend (LY-040, ADR 0019), in the web
 * app and the API with each person's own session. docs/demo-script.md, add-on G.
 *
 *  1. Platform › Capabilities › Detection in three columns (Bronze, Silver, Gold, NB-070);
 *     defender-xdr with its counts per layer.
 *  2. Where SEC-INC-48213 came from: its lineage down to the Bronze items, the raw Defender
 *     alert for rkeller (SOC L2, audited `bronze.raw_viewed`), never for avogel (SOC L1)
 *     or admin1 (a platform admin reads no business data).
 *  3. The mock world's Databricks model as an external backend: `vs-layers conformance` in
 *     the worker (the lakehouse image), the signed report uploaded by admin1, the owner
 *     approval by sbrunner (CISO office), the activation by admin2; the incident's raw
 *     Defender alert reaches the lakehouse with the same hash, and no CID source ships.
 *  4. A recorded shadow of a defender-xdr candidate (admin1's commit of the Silver notebook
 *     `capabilities/detection/silver/silver-defender-xdr.ipynb`, which continues flow defender-xdr
 *     since NB-060), started by admin2 on Bronze batches and promoted by admin2 with them
 *     on the notebook page; the promotion canary passes with its step `bronze_shipped`.
 *  5. A reprocess of what the old PROD version rejected, requested by admin1 and approved
 *     by pfrei as SOC lead.
 *  6. admin2 deactivates the backend on Admin → Layers.
 *  7. `vs-layers verify` clean, and every `bronze.*` and `layers.*` step in the audit trail.
 *
 * Changes the world for good, like the rest of the suite: run it on a fresh reset.
 */
const state: {
  defenderSignal?: string;
  defenderSha?: string;
  reportId?: string;
  candidate?: Version;
  oldProd?: number;
  activated?: boolean;
} = {};

test("Platform › Capabilities: Bronze, Silver and Gold, defender-xdr with its counts per layer", async ({
  browser,
}) => {
  const page = await people.page(browser, "admin1");
  await test.step("NB-070: /admin/flows redirects to Platform › Capabilities; the three bands are the capability page's Pipeline window, literally headed Bronze, Silver and Gold", async () => {
    await page.goto("/admin/flows");
    await expect(page).toHaveURL(/\/admin\/capabilities$/);
    await page.goto("/admin/capabilities/detection");
    const bands = main(page).getByRole("region", { name: "Pipeline", exact: true });
    await expect(bands.getByRole("heading", { level: 3 })).toHaveText(
      ["Bronze", "Silver", "Gold"],
      {
        timeout: 20_000,
      },
    );
    const bronze = bands.getByRole("region", { name: "Bronze", exact: true });
    const xdrSource = bronze.getByRole("article", { name: "Microsoft Defender XDR" });
    await expect(xdrSource).toContainText(/last item|no item yet/);
    await expect(
      xdrSource.getByRole("list", { name: "Bronze items of Microsoft Defender XDR per UTC day" }),
    ).toBeVisible();
    await test.step("BD-007: each source links its Bronze notebook (the connector page it continues)", async () => {
      await expect(xdrSource.getByRole("link", { name: `bronze-${XDR}.ipynb` })).toHaveAttribute(
        "href",
        `/admin/capabilities/detection/notebooks/bronze-${XDR}`,
      );
    });
    const silver = bands.getByRole("region", { name: "Silver", exact: true });
    await expect(silver.getByRole("link", { name: `silver-${XDR}.ipynb` })).toBeVisible();
    await expect(silver).toContainText(/in \S+ · out \S+ · rejected \S+/);
    const gold = bands.getByRole("region", { name: "Gold", exact: true });
    await expect(gold.getByRole("link", { name: "gold.ipynb" })).toBeVisible();
  });

  await page.goto(`/admin/flows/${XDR}`);
  const pipeline = main(page).getByRole("list", { name: "From Bronze to Gold" });
  await expect(pipeline).toBeVisible({ timeout: 20_000 });
  await test.step("BD-007: each step is headed by its layer's name", async () => {
    await expect(pipeline.getByRole("heading", { level: 3 })).toHaveText([
      "Bronze",
      "Silver",
      "Gold",
    ]);
  });
  await expect(pipeline.locator('[data-layer="bronze"]')).toContainText(
    /Bronze\s*\d[\d,']* items?/,
  );
  await expect(pipeline.locator('[data-layer="silver"]')).toContainText(
    /\d[\d,']* signals, \d[\d,']* ignored, \d[\d,']* rejected/,
  );
  await expect(pipeline.locator('[data-layer="gold"]')).toContainText(
    /\d[\d,']* work items opened, \d[\d,']* joined/,
  );
  await expect(main(page)).toContainText("Counts only, never a work item, a signal or a value.");
  await test.step("the people who build the pipeline see its shape, never a work item (LY-T11)", async () => {
    await expect(main(page)).not.toContainText(/SEC-INC-\d+/);
  });
});

test("the lineage of SEC-INC-48213 down to its Bronze items, and rkeller's raw view", async ({
  browser,
}) => {
  const page = await people.page(browser, "rkeller");
  const lineage = obj(await api(page, `/tickets/${INCIDENT}/lineage`));
  const signals = list(lineage["signals"]).map(obj);
  const defender = signals.find((s) => str(s["sourceId"]) === DEFENDER_SOURCE);
  expect(defender, `${INCIDENT} has a ${DEFENDER_SOURCE} signal`).toBeDefined();
  const item = obj(obj(defender?.["bronze"])["item"]);
  expect(["recorded", "sealed"]).toContain(str(obj(defender?.["bronze"])["state"]));
  expect(str(item["payloadSha256"])).toMatch(/^[0-9a-f]{64}$/);
  expect(defender?.["rawViewable"]).toBe(true);
  state.defenderSignal = str(defender?.["signalId"]);
  state.defenderSha = str(item["payloadSha256"]);

  await page.goto(`/tickets/${INCIDENT}`);
  const panel = main(page).getByRole("region", { name: "Lineage" });
  await panel.getByRole("button", { name: "Show lineage" }).click();
  const table = panel.getByRole("region", { name: "Signals and the Bronze items they came from" });
  const row = table.getByRole("row").filter({ hasText: DEFENDER_SOURCE });
  await expect(row).toContainText(/Recorded|Sealed/);
  await expect(row).toContainText(`${DEFENDER_SOURCE} v`);
  const before = (await records(await people.page(browser, "auditor1"), "bronze.raw_viewed"))
    .length;
  await row.getByRole("button", { name: /^Open the raw item of signal / }).click();
  const dialog = page.getByRole("dialog", { name: "Raw item" });
  await expect(dialog).toContainText("This view is recorded in the audit trail.");
  await expect(dialog).toContainText(state.defenderSha);
  await expect(dialog).toContainText("(checked)");
  await expect(
    dialog.getByRole("region", { name: "Raw payload" }).or(dialog.getByLabel("Raw payload")),
  ).toBeVisible();
  await dialog.getByRole("button", { name: "Close" }).click();
  await test.step("exactly one sensitive read, audited without a value (NFR-06, ADR 0019 3.3)", async () => {
    await expect
      .poll(
        async () =>
          (await records(await people.page(browser, "auditor1"), "bronze.raw_viewed")).length,
        { message: "one bronze.raw_viewed record more", timeout: 60_000 },
      )
      .toBe(before + 1);
    const viewed = (await records(await people.page(browser, "auditor1"), "bronze.raw_viewed"))[0];
    expect(str(viewed?.["actorId"])).toBe("rkeller");
    expect(JSON.stringify(viewed)).not.toContain("KNOTS e2e");
  });
});

test("avogel (SOC L1) and admin1 never open a raw item", async ({ browser }) => {
  const signal = state.defenderSignal;
  expect(signal, "needs the lineage step").toBeTruthy();
  const avogel = await people.page(browser, "avogel");
  await test.step("the raw view refuses her role before it reads anything (403 for every id, L7)", async () => {
    expect((await avogel.request.get(`/api/v1/signals/${signal ?? ""}/raw`)).status()).toBe(403);
  });
  await test.step("a SOC L1 incident she works: its lineage, without the raw item button", async () => {
    const incidents = list(await api(avogel, "/tickets?type=incident&limit=50")).map(obj);
    let readable: string | undefined;
    for (const incident of incidents) {
      const id = str(incident["id"]);
      const response = await avogel.request.get(`/api/v1/tickets/${id}/lineage`);
      if (!response.ok()) continue;
      const found = obj((await response.json()) as Json);
      const signals = list(found["signals"]).map(obj);
      if (signals.length > 0) {
        expect(
          signals.every((s) => s["rawViewable"] !== true),
          id,
        ).toBe(true);
        readable = id;
        break;
      }
    }
    expect(readable, "a SOC L1 incident with signals").toBeDefined();
    await avogel.goto(`/tickets/${readable ?? ""}`);
    const panel = main(avogel).getByRole("region", { name: "Lineage" });
    await panel.getByRole("button", { name: "Show lineage" }).click();
    await expect(
      panel.getByRole("region", { name: "Signals and the Bronze items they came from" }),
    ).toBeVisible();
    await expect(panel.getByRole("button", { name: /^Open the raw item/ })).toHaveCount(0);
  });

  await test.step("a platform admin reads no business data: no lineage, no raw item (LY-T11)", async () => {
    const admin = await people.page(browser, "admin1");
    expect((await admin.request.get(`/api/v1/signals/${signal ?? ""}/raw`)).status()).toBe(403);
    expect((await admin.request.get(`/api/v1/tickets/${INCIDENT}/lineage`)).status()).toBe(404);
  });
});

test("the mock world's lakehouse activated with sbrunner's owner approval by admin2", async ({
  browser,
}) => {
  test.setTimeout(20 * MINUTE);
  const admin1 = await people.page(browser, "admin1");
  const admin2 = await people.page(browser, "admin2");
  const activatedByAnEarlierRunOnTheSameWorld =
    obj((await backend(admin2))["backend"])["active"] === true;
  if (activatedByAnEarlierRunOnTheSameWorld) {
    state.activated = true;
    return;
  }
  const { out, instanceId } =
    await test.step("the operator runs the suite in the worker with the deployment's configuration", () => {
      const reportLines = inWorker(CONFORMANCE, "LY040-REPORT");
      const instance = inWorker(
        'from vibesoar_layers_databricks.adapter import DatabricksAdapter\nprint("LY040-INSTANCE " + str(DatabricksAdapter().configuration()["instanceId"]))\n',
        "LY040-INSTANCE",
      )[0];
      return { out: reportLines, instanceId: instance };
    });
  expect(out, "the signed report").toHaveLength(1);
  const upload = JSON.parse(out[0] ?? "{}") as JsonObject;
  expect(
    list(upload["cases"])
      .map(obj)
      .every((c) => c["passed"] === true),
    "every case",
  ).toBe(true);

  const report = obj(await post(admin1, `/layers/backends/${BACKEND}/conformance-reports`, upload));
  expect(report["signatureVerified"], "the report key verifies the signature").toBe(true);
  expect(report["passed"]).toBe(true);
  expect(str(report["uploadedBy"])).toBe("admin1");
  state.reportId = str(report["id"]);

  const activation = {
    conformanceReportId: str(report["id"]),
    adapterVersion: str(report["adapterVersion"]),
    configurationSha256: str(report["configurationSha256"]),
    instanceId: instanceId ?? "",
    justification: ACTIVATION_JUSTIFICATION,
    note: UPLOAD_NOTE,
    outsourcingAssessmentConfirmed: true,
  };
  await test.step("no activation without the owner: admin2 is refused", async () => {
    const early = await admin2.request.post(`/api/v1/layers/backends/${BACKEND}/activate`, {
      data: { ...activation, ownerApprovalId: "00000000-0000-4000-8000-000000000000" },
    });
    expect([403, 404, 409, 422]).toContain(early.status());
  });

  /** The owner group's approver, with her own session. */
  const owner = await sbrunner(browser);
  const approval = obj(
    await post(owner, `/layers/backends/${BACKEND}/approve-owner`, {
      conformanceReportId: str(report["id"]),
      configurationSha256: str(report["configurationSha256"]),
      justification: OWNER_JUSTIFICATION,
      note: "Approved for the CISO office.",
    }),
  );
  expect(str(approval["approverId"])).toBe("sbrunner");

  await test.step("the uploader never activates his own report (four-eyes, LG11)", async () => {
    const own = await admin1.request.post(`/api/v1/layers/backends/${BACKEND}/activate`, {
      data: { ...activation, ownerApprovalId: str(approval["id"]) },
    });
    expect([403, 409]).toContain(own.status());
  });

  const active = obj(
    await post(admin2, `/layers/backends/${BACKEND}/activate`, {
      ...activation,
      ownerApprovalId: str(approval["id"]),
    }),
  );
  expect(obj(active["backend"])["active"]).toBe(true);
  const newest = obj(list(active["activations"])[0]);
  expect(str(newest["kind"])).toBe("activate");
  expect(str(newest["actorId"])).toBe("admin2");
  expect(str(newest["ownerApprovedBy"])).toBe("sbrunner");
  state.activated = true;

  await test.step("Admin → Layers shows it to platform admins, read only for auditors", async () => {
    await admin2.goto("/admin/layers");
    await test.step("BD-007: what the page counts sits under the layer it counts", async () => {
      for (const name of ["Bronze", "Silver", "Gold"]) {
        await expect(
          main(admin2).getByRole("heading", { level: 2, name, exact: true }),
        ).toBeVisible({
          timeout: 20_000,
        });
      }
    });
    await expect(main(admin2)).toContainText(BACKEND);
    await expect(main(admin2).getByRole("button", { name: `Deactivate ${BACKEND}` })).toBeVisible();
    const auditor = await people.page(browser, "auditor1");
    await auditor.goto("/admin/layers");
    await expect(main(auditor)).toContainText(BACKEND, { timeout: 20_000 });
    await expect(main(auditor).getByRole("button", { name: /^Deactivate/ })).toHaveCount(0);
  });
});

test("the incident's raw Defender alert reaches the lakehouse with the same hash, no CID", async ({
  browser,
}) => {
  test.setTimeout(25 * MINUTE);
  expect(state.activated, "needs the activation step").toBe(true);
  expect(state.defenderSignal, "needs the lineage step").toBeTruthy();
  const admin2 = await people.page(browser, "admin2");
  /** Shipping runs every minute, in the background of the intake (LG3). */
  const defenderFilesShipped = async () => {
    const shipping = list((await backend(admin2))["shipping"]).map(obj);
    return num(shipping.find((s) => str(s["sourceId"]) === DEFENDER_SOURCE)?.["files"]);
  };
  await expect
    .poll(defenderFilesShipped, {
      message: `${DEFENDER_SOURCE} shipped`,
      timeout: 10 * MINUTE,
      intervals: [10_000],
    })
    .toBeGreaterThan(0);
  const shipping = list((await backend(admin2))["shipping"]).map(obj);
  await test.step("CID never leaves (LAYERS L12): a cid source has no file and stays out of the spool", () => {
    for (const source of CID_SOURCES) {
      expect(num(shipping.find((s) => str(s["sourceId"]) === source)?.["files"]), source).toBe(0);
    }
  });
  /**
   * FT-003: each run ships the oldest unshipped rows of a source, a batch at a time; later
   * in a run (the suite in reverse order) the spool is longer, and the incident's alert
   * comes in a later run than the first file. Read until it is there, then exactly once.
   */
  let rows: string[][] = [];
  await expect
    .poll(
      () => {
        const held = inWorker(LAKEHOUSE_HELD, "LY040-HELD", {
          LY040_IDS: state.defenderSignal ?? "",
        });
        rows = JSON.parse(held[0] ?? "[]") as string[][];
        return rows.length;
      },
      {
        message: "the incident's alert in the lakehouse",
        timeout: 10 * MINUTE,
        intervals: [15_000],
      },
    )
    .toBeGreaterThan(0);
  expect(rows, "the lakehouse holds the alert exactly once").toHaveLength(1);
  expect(rows[0]?.[0]).toBe(state.defenderSignal);
  expect(rows[0]?.[1], "the hash the raw view showed").toBe(state.defenderSha);
  expect(rows[0]?.[3]).toBe("1");
});

test("probe alerts rejected by the PROD version are kept in Bronze", async ({ browser }) => {
  test.setTimeout(10 * MINUTE);
  const admin1 = await people.page(browser, "admin1");
  state.oldProd = await prodVersion(admin1);
  const rejected = async () => num(sourceCounts(await layers(admin1), XDR)["rejected"]);
  const before = await rejected();
  expect(inWorker(PROBE_ALERTS, "LY040-PROBES", { LY040_PROBES: String(PROBES) })).toEqual([
    String(PROBES),
  ]);
  await expect
    .poll(rejected, { message: "the probes rejected and kept", timeout: 5 * MINUTE })
    .toBeGreaterThanOrEqual(before + PROBES);
});

test("admin1's defender-xdr candidate is shadow-tested on recorded batches by admin2", async ({
  browser,
}) => {
  test.setTimeout(30 * MINUTE);
  const admin1 = await people.page(browser, "admin1");
  const sha = commitCandidate();
  const versionOf = async () => (await flowVersions(admin1)).find((v) => v.commitSha === sha);
  if ((await versionOf()) === undefined) {
    await test.step("NB-070: Platform › Capabilities syncs flows, connectors and notebooks", async () => {
      await admin1.goto("/admin/capabilities");
      await main(admin1).getByRole("button", { name: "Sync from repository" }).click();
      await expect(main(admin1).getByText(/new notebook versions? registered/)).toBeVisible({
        timeout: 60_000,
      });
    });
  }
  let candidate: Version | undefined;
  await expect
    .poll(
      async () => {
        candidate = await versionOf();
        return candidate !== undefined && candidate.status !== "draft";
      },
      { message: "the candidate's notebook test", timeout: 5 * MINUTE, intervals: [5000] },
    )
    .toBe(true);
  if (candidate === undefined) throw new Error("no candidate version");
  const number = candidate.version;
  if (candidate.status !== "in_test" && candidate.status !== "in_prod") {
    await deployInUi(
      admin1,
      XDR_SILVER,
      number,
      "LY-040 e2e: the Defender XDR flow's candidate is replayed on recorded Bronze batches.",
      "LY-040 e2e: replayed on recorded batches.",
    );
    await expect.poll(async () => (await versionOf())?.status, { timeout: MINUTE }).toBe("in_test");
  }
  state.candidate = { ...candidate, status: "in_test" };
  /**
   * The scenarios on TEST: the deploy queued every scenario of the commit (NB-015).
   * The newest run of each scenario of the commit.
   */
  const scenarioRuns = async () => {
    const newest = new Map<string, JsonObject>();
    for (const run of list(
      await api(admin1, `/flows/${XDR}/versions/${String(number)}/scenario-runs`),
    ).map(obj)) {
      const id = str(run["scenarioId"]);
      if (str(run["commitSha"]) === sha && !newest.has(id)) newest.set(id, run);
    }
    return [...newest.values()];
  };
  const finished = (runs: JsonObject[]) =>
    runs.length >= 2 && runs.every((r) => !["pending", "running"].includes(str(r["status"])));
  await expect
    .poll(async () => finished(await scenarioRuns()), {
      message: "the scenario runs",
      timeout: 10 * MINUTE,
      intervals: [10_000],
    })
    .toBe(true);
  expect(
    (await scenarioRuns()).filter((r) => str(r["status"]) !== "passed"),
    "every scenario passes on TEST",
  ).toEqual([]);

  const admin2 = await people.page(browser, "admin2");
  const shadowRuns = async () =>
    list(await api(admin2, `/flows/${XDR}/versions/${String(number)}/shadow-runs`)).map(obj);
  await test.step("admin2 (not the author) replays it on Bronze batches of the last 24 hours; the notebook page has no control to start a shadow run (NB-070), so admin2 makes the call the flow page's dialog made", async () => {
    if (!(await shadowRuns()).some((r) => r["recorded"] === true)) {
      const to = new Date(Math.floor(Date.now() / MINUTE) * MINUTE);
      const from = new Date(to.getTime() - 24 * 60 * MINUTE);
      await post(admin2, `/flows/${XDR}/versions/${String(number)}/shadow-runs`, {
        commitSha: sha,
        batches: 5,
        recorded: { from: from.toISOString(), to: to.toISOString() },
      });
    }
  });
  let done: JsonObject | undefined;
  await expect
    .poll(
      async () => {
        done = (await shadowRuns()).find(
          (r) => r["recorded"] === true && r["status"] === "completed",
        );
        return done !== undefined;
      },
      { message: "the recorded shadow run", timeout: 10 * MINUTE, intervals: [5000] },
    )
    .toBe(true);
  expect(num(done?.["batches"]), "recorded batches compared").toBeGreaterThanOrEqual(3);
  expect(num(done?.["changed"]) + num(done?.["new"]) + num(done?.["missing"])).toBe(0);
  expect(num(done?.["same"])).toBeGreaterThan(0);
  expect(str(done?.["startedBy"])).toBe("admin2");
  await test.step("the gate counts the recorded batches (L8)", async () => {
    await openVersion(admin2, number);
    const shadow = checklistOf(admin2, number)
      .getByRole("listitem")
      .filter({ hasText: "Shadow against PROD" });
    await expect(shadow).toContainText(/\d+ of \d+ batches reviewed/);
  });
});

test("admin2 promotes the candidate with its recorded batches; the canary ships to Bronze's copy", async ({
  browser,
}) => {
  test.setTimeout(25 * MINUTE);
  const candidate = state.candidate;
  expect(candidate, "needs the recorded shadow step").toBeDefined();
  const number = candidate?.version ?? 0;
  const admin2 = await people.page(browser, "admin2");
  const status = async () =>
    (await flowVersions(admin2)).find((v) => v.version === number)?.status ?? "";
  if ((await status()) !== "in_prod") {
    await openVersion(admin2, number);
    await expect(checklistOf(admin2, number)).toContainText(
      "Every check passed: this version may be promoted.",
      { timeout: 5 * MINUTE },
    );
    await promoteInUi(
      admin2,
      pageClient(admin2, "admin2"),
      XDR_SILVER,
      number,
      "Scenarios passed; the recorded shadow run found every record the same.",
    );
    await expect.poll(status, { timeout: MINUTE }).toBe("in_prod");
  }
  /** The promotion canary: the flow's path, and its item shipped to the active backend. */
  let run: JsonObject | undefined;
  await expect
    .poll(
      async () => {
        run = list(await api(admin2, `/canary/runs?flowId=${XDR}&limit=50`))
          .map(obj)
          .find(
            (r) =>
              str(r["trigger"]) === "promotion" &&
              num(r["version"]) === number &&
              ["passed", "failed", "error"].includes(str(r["status"])),
          );
        return run !== undefined;
      },
      { message: "the promotion canary", timeout: 15 * MINUTE, intervals: [15_000] },
    )
    .toBe(true);
  const steps = list(run?.["steps"]).map(obj);
  expect(str(run?.["status"]), JSON.stringify(steps.map((s) => [s["name"], s["status"]]))).toBe(
    "passed",
  );
  expect(steps.find((s) => str(s["name"]) === "bronze_recorded")?.["status"]).toBe("passed");
  expect(steps.find((s) => str(s["name"]) === "bronze_shipped")?.["status"]).toBe("passed");
  expect(obj((await backend(admin2))["backend"])["degraded"]).not.toBe(true);
});

test("a reprocess requested by admin1 and approved by pfrei as SOC lead", async ({ browser }) => {
  test.setTimeout(15 * MINUTE);
  const admin1 = await people.page(browser, "admin1");
  const prod = await prodVersion(admin1);
  expect(prod, "a PROD version newer than the one that rejected the probes").toBeGreaterThan(
    state.oldProd ?? Number.MAX_SAFE_INTEGER,
  );
  const runs = async (page: Page) => list(await api(page, `/flows/${XDR}/reprocess-runs`)).map(obj);
  if (!(await runs(admin1)).some((r) => str(r["requestedBy"]) === "admin1")) {
    await admin1.goto(`/admin/flows/${XDR}`);
    await main(admin1).getByRole("button", { name: "Reprocess rejected items" }).click();
    const dialog = admin1.getByRole("dialog", { name: /^Reprocess rejected items of / });
    await dialog.getByRole("combobox", { name: "Reason" }).selectOption("flow_defect");
    await dialog.getByRole("textbox", { name: /^Justification/ }).fill(REPROCESS_JUSTIFICATION);
    await dialog.getByRole("button", { name: "Request reprocessing" }).click();
    await expect(dialog).toHaveCount(0, { timeout: 30_000 });
    await expect(main(admin1)).toContainText("Reprocessing requested. A SOC lead decides it.");
  }
  const request = (await runs(admin1)).find((r) => str(r["requestedBy"]) === "admin1") ?? {};
  await test.step("admin1 cannot decide it: he reads the runs only", async () => {
    const own = await admin1.request.post(`/api/v1/reprocess-runs/${str(request["id"])}/approve`, {
      data: { flowVersion: num(request["flowVersion"]) },
    });
    expect([403, 409]).toContain(own.status());
  });

  if (str(request["status"]) === "requested") {
    const lead = await pfreiAsLead(browser);
    await lead.goto(`/admin/flows/${XDR}`);
    await main(lead)
      .getByRole("button", { name: "Approve the reprocess request of admin1" })
      .click();
    const dialog = lead.getByRole("dialog", { name: /^Approve reprocessing of / });
    await expect(dialog).toContainText(REPROCESS_JUSTIFICATION);
    await dialog.getByRole("button", { name: "Approve" }).click();
    await expect(dialog).toHaveCount(0, { timeout: 30_000 });
  }
  let finished: JsonObject | undefined;
  await expect
    .poll(
      async () => {
        finished = (await runs(admin1)).find((r) => str(r["id"]) === str(request["id"]));
        return str(finished?.["status"]);
      },
      { message: "the reprocess run", timeout: 10 * MINUTE, intervals: [5000] },
    )
    .toBe("finished");
  expect(str(finished?.["decidedBy"])).toBe("pfrei");
  expect(num(finished?.["itemsSelected"])).toBeGreaterThanOrEqual(PROBES);
  /** The probes have no severity and no time of their own: still rejected, never stored. */
  const probesRejectedAgain = num(finished?.["rejectedAgain"]);
  expect(probesRejectedAgain).toBeGreaterThanOrEqual(PROBES);
});

test("admin2 deactivates the lakehouse backend at once on Admin → Layers", async ({ browser }) => {
  const admin2 = await people.page(browser, "admin2");
  const history = list((await backend(admin2))["activations"]).map(obj);
  expect(
    history.some((a) => str(a["kind"]) === "activate"),
    "needs the activation step",
  ).toBe(true);
  await admin2.goto("/admin/layers");
  const deactivate = main(admin2).getByRole("button", { name: `Deactivate ${BACKEND}` });
  if (obj((await backend(admin2))["backend"])["active"] === true) {
    await expect(deactivate).toBeVisible({ timeout: 20_000 });
    await deactivate.click();
    const dialog = admin2.getByRole("dialog", { name: `Deactivate the backend ${BACKEND}` });
    await dialog.getByRole("textbox", { name: /^Reason/ }).fill(DEACTIVATION_REASON);
    await dialog.getByRole("button", { name: "Deactivate now" }).click();
    await expect(dialog).toHaveCount(0, { timeout: 30_000 });
    await expect
      .poll(async () => obj((await backend(admin2))["backend"])["active"], { timeout: 30_000 })
      .toBe(false);
    await expect(main(admin2).getByRole("button", { name: `Deactivate ${BACKEND}` })).toHaveCount(
      0,
    );
  }
  const found = await backend(admin2);
  expect(obj(found["backend"])["active"]).toBe(false);
  const newest = obj(list(found["activations"])[0]);
  expect(str(newest["kind"])).toBe("deactivate");
  expect(str(newest["actorId"])).toBe("admin2");
});

test("vs-layers verify is clean over the Bronze retention", () => {
  const to = new Date();
  const from = new Date(to.getTime() - 14 * 24 * 60 * MINUTE);
  const verify = uvRun([
    "vs-layers",
    "verify",
    "--from",
    from.toISOString(),
    "--to",
    to.toISOString(),
  ]);
  expect(verify.status, `${verify.stdout.slice(-2000)}\n${verify.stderr.slice(-1000)}`).toBe(0);
  const lines = verify.stdout
    .split("\n")
    .filter((line) => line.startsWith("{"))
    .map((line) => JSON.parse(line) as JsonObject);
  const summary = lines.at(-1) ?? {};
  expect(num(summary["failed"] ?? 0), JSON.stringify(summary)).toBe(0);
  expect(
    num(summary["intact"] ?? summary["verified"] ?? 0),
    JSON.stringify(summary),
  ).toBeGreaterThan(0);
});

test("every bronze.* and layers.* step of the run is in the audit trail", async ({ browser }) => {
  const auditor = await people.page(browser, "auditor1");
  const verify = uvRun(["vs-audit", "verify"]);
  expect(verify.status, `${verify.stdout}\n${verify.stderr}`).toBe(0);
  const wanted: [string, (p: JsonObject, r: JsonObject) => boolean][] = [
    ["bronze.sealed", () => true],
    ["bronze.raw_viewed", (_, r) => str(r["actorId"]) === "rkeller"],
    ["layers.conformance_uploaded", (_, r) => str(r["actorId"]) === "admin1"],
    ["layers.backend_owner_approved", (_, r) => str(r["actorId"]) === "sbrunner"],
    ["layers.backend_activated", (_, r) => str(r["actorId"]) === "admin2"],
    ["layers.backend_deactivated", (_, r) => str(r["actorId"]) === "admin2"],
    ["flow.replay_started", (_, r) => str(r["actorId"]) === "admin2"],
    ["flow.replay_finished", () => true],
    ["flow.reprocess_requested", (_, r) => str(r["actorId"]) === "admin1"],
    ["flow.reprocess_approved", (_, r) => str(r["actorId"]) === "pfrei"],
    ["flow.reprocess_finished", () => true],
  ];
  const missing: string[] = [];
  for (const [action, matches] of wanted) {
    const found = (await records(auditor, action)).some((r) => matches(payload(r), r));
    if (!found) missing.push(action);
  }
  expect(missing, "audit records of the run").toEqual([]);
  /** Each step carries its justification, never a payload (BD-001, LG13). */
  const activated = (await records(auditor, "layers.backend_activated"))[0] ?? {};
  expect(JSON.stringify(activated)).toContain("OA-2026-17");
  for (const action of ["bronze.raw_viewed", "flow.replay_finished", "flow.reprocess_finished"]) {
    for (const record of await records(auditor, action)) {
      expect(JSON.stringify(record), action).not.toContain("KNOTS e2e reprocess probe");
    }
  }
});

import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import { expect, test, type Browser, type Page } from "@playwright/test";

import { signIn } from "../operators/session";
import { answerKeycloak } from "../src/auth";
import { stageDemoChanges, WORLD_URL, worldAdminToken } from "../src/changes";
import { FLOWS_REPO, commitAsAdmin1, pushContent } from "../src/content";
import {
  ISOLATE_ACT,
  type Json,
  type JsonObject,
  XDR_INTAKE,
  check,
  gate,
  list,
  notebookPage,
  notebookRound,
  num,
  obj,
  pageClient,
  payload,
  prodVersion,
  readShadows,
  records as auditRecords,
  resumeConnectorIfStopped,
  statusOf,
  str,
  sumReads,
  version as versionOf,
  versions as notebookVersions,
  versionBase,
  type Client,
} from "../src/notebooks";
import {
  approveOwnerInUi,
  deployInUi,
  gateOpens,
  openNotebookVersion,
  promoteButtonOf,
  promoteInUi,
  rollbackInUi,
  versionCard,
} from "../src/notebookUi";
import { cast, saveSession } from "../src/people";
import { activateRole, deactivateRole } from "../src/roles";
import { changesWorld } from "../src/world";

/**
 * Connectors and actions as versioned content (CN-040, ADR 0018), in the web app, with
 * each person's own session. docs/demo-script.md, add-on F. Since NB-060 (ADR 0021) the
 * demo's changes are notebooks (NB-051): `detection/bronze-defender-xdr` v2 (the Bronze
 * intake of Defender XDR) and `detection/act-defender-endpoint-endpoint-isolate` v2 (the
 * Act notebook of `endpoint.isolate`), with the notebook life cycle (NB-015) on the
 * notebook pages of Platform › Capabilities (NB-070).
 *
 *  1. The user's question: the Defender XDR flow names its input connector, and the
 *     connector page shows the request that fetches the alerts (`GET …/alerts_v2`).
 *  2. bronze-defender-xdr v2 (K16): admin1 committed and deployed it with a justification
 *     (the setup below, as `scripts/demo_capabilities.py --changes` commits it); admin1
 *     cannot promote his own version; the read shadow against PROD shows only `same`;
 *     admin2 promotes it; the promotion's canary round passes.
 *  3. The Act notebook of endpoint.isolate v2: sbrunner approves it as the owner team,
 *     admin2 promotes it; its canary on the canary device stays a dry run; a real
 *     isolation on SEC-INC-48213 still waits for its four-eyes approval and records the
 *     version that executed it.
 *  4. A version that breaks a canary: admin1 commits bronze-defender-xdr v3 (the alerts
 *     mapped as another kind, which the flow ignores), deploys it, admin2 promotes it; the
 *     canary round fails and marks it degraded; admin1 rolls back to v2 in one click.
 *  5. The emergency stop by pfrei (SOC lead): the banner, and pfrei cannot resume.
 *  6. The evidence bundle as auditor1; every step of the run is in the audit trail.
 *
 * Needs the live reset (docs/runbook.md 2.1) and, for the mock world's admin routes
 * (the native switch and the read shadow's probe alerts), the admin token file in
 * VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE and the mock world in VIBESOAR_MOCK_WORLD_URL;
 * every commit is fetched into the stack's content repository (e2e/src/content.ts).
 * Changes the world for good, like the rest of the suite: run it on a fresh reset.
 */
const people = cast();
changesWorld(
  "Defender XDR native in the mock world's PROD",
  "detection/bronze-defender-xdr v2 and the endpoint.isolate Act v2 in PROD (unless 18-capabilities promoted them first)",
  "bronze-defender-xdr v3 degraded and retired, PROD back on v2",
  "LAPTOP-ZH-0412 isolated again on SEC-INC-48213 (approved by msteiner)",
  "tenable stopped by pfrei and resumed by admin1",
);
let sbrunnerPage: Page | undefined;
test.afterAll(async ({ browser }) => {
  await test.step("FT-003: tenable runs again for the next file, also when step 5 failed before admin1's resume (admin1 never stopped it, so he may resume it)", async () => {
    await resumeConnectorIfStopped(
      client(await admin1(browser), "admin1"),
      STOPPED,
      "FT-003 e2e: the stop of this spec ends with it; tenable runs again.",
    );
  });
  await sbrunnerPage?.context().close();
  await people.close();
});

const XDR = "defender-xdr";
const STOPPED = "tenable";
const INCIDENT = "SEC-INC-48213";
const LAPTOP = "device:laptop-zh-0412";
const MINUTE = 60_000;
const XDR_FILE = "bronze-defender-xdr.ipynb";
/** Its path in the capability folder: the kind's folder (FT-012). */
const XDR_PATH = `bronze/${XDR_FILE}`;

const JUSTIFICATION_V3 =
  "Defender XDR alerts are classified as incidents from now on; the flow is adapted in a " +
  "follow-up change (NB-071 e2e: a Bronze notebook version that breaks the canary).";
const PROMOTION_V2 =
  "Defender XDR read in Graph's own shape; the read shadow found every PROD alert unchanged.";
const PROMOTION_SCRIPT =
  "endpoint.isolate looks the machine up by name and refuses an ambiguous name; the CISO " +
  "office approved it as the owner team.";
const PROMOTION_V3 =
  "Promoted on the author's request; the read shadow shows the changed kind (NB-071 e2e).";
const BROKEN_V3 = "detection: bronze-defender-xdr v3, alerts as incidents (NB-071 e2e)";

function main(page: Page) {
  return page.getByRole("main");
}

/** A read with the person's own session, as the web app makes it. */
async function api(page: Page, path: string): Promise<Json> {
  const response = await page.request.get(`/api/v1${path}`);
  expect(response.ok(), `GET ${path}: HTTP ${String(response.status())}`).toBe(true);
  return (await response.json()) as Json;
}

async function admin1(browser: Browser): Promise<Page> {
  return people.page(browser, "admin1");
}

async function admin2(browser: Browser): Promise<Page> {
  return people.page(browser, "admin2");
}

async function auditor(browser: Browser): Promise<Page> {
  return people.page(browser, "auditor1");
}

function client(page: Page, who: string): Client {
  return pageClient(page, who);
}

/** sbrunner (CISO office) is not one of the suite's six demo users: the operators' sign-in. */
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
    justification: "CN-040 e2e: emergency stop of a connector as SOC lead",
    reauthenticate: (p) => answerKeycloak(p, "pfrei"),
  });
  if (steppedUp) await saveSession(person.context, "pfrei");
  return person.page;
}

/** The connector definition as the connectors pages read it (the code-era stop, step 5). */
async function definition(page: Page, id: string): Promise<JsonObject> {
  const all = list(await api(page, "/connectors/definitions")).map(obj);
  return all.find((d) => str(d["connectorId"]) === id) ?? {};
}

/** Audit records of one action, newest first (an auditor's read). */
async function records(page: Page, action: string): Promise<JsonObject[]> {
  return auditRecords(client(page, "reader"), action);
}

/** The flow canary runs a round started, once they finished; their statuses. */
async function flowCanaries(page: Page, round: JsonObject): Promise<string[]> {
  const wanted = new Set(list(round["flowRunIds"]).map(str));
  expect(wanted.size, "the round runs the canaries of the source's flows").toBeGreaterThan(0);
  let statuses: string[] = [];
  await expect
    .poll(
      async () => {
        const runs = list(await api(page, "/canary/runs?limit=200"))
          .map(obj)
          .filter((r) => wanted.has(str(r["id"])));
        statuses = runs.map((r) => str(r["status"]));
        return runs.length === wanted.size && statuses.every((s) => s !== "running");
      },
      { message: "the flow canaries of the round finish", timeout: 10 * MINUTE },
    )
    .toBe(true);
  return statuses;
}

/** A dialog of the connector page that only asks for a reason (stop, resume). */
async function reasonDialog(page: Page, title: string, submit: string, reason: string) {
  const dialog = page.getByRole("dialog", { name: title });
  await dialog.getByRole("textbox", { name: /^Reason/ }).fill(reason);
  await dialog.getByRole("button", { name: submit }).click();
  await expect(dialog).toHaveCount(0, { timeout: 30_000 });
}

/**
 * Synthetic records in PROD's Defender XDR, so the read shadow has alerts to compare:
 * Graph lists them like any alert, and the flow rejects them (no title severity or time
 * of its own), so they open no work item. Spread over a minute: the shadow reads every
 * 4th PROD poll.
 */
async function probeAlerts(count: number): Promise<void> {
  const token = worldAdminToken();
  for (let i = 0; i < count; i += 1) {
    const response = await fetch(`${WORLD_URL}/_world/prod/inject`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        events: [
          {
            product: XDR,
            kind: "alert",
            payload: { title: "KNOTS e2e read shadow probe (synthetic)" },
          },
        ],
      }),
    });
    expect(response.status, "the mock world takes the probe").toBe(200);
    await new Promise((done) => setTimeout(done, 5000));
  }
}

/**
 * admin1's commit of bronze-defender-xdr v3 over v2: the declared `alerts_v2` record maps
 * every alert as an incident (on notebooks the Bronze notebook reads, ND17), its test and
 * its scenarios expect that kind. Committed once, then pushed.
 */
function commitBrokenVersion(): void {
  const folder = resolve(FLOWS_REPO, "capabilities/detection");
  const notebookFile = resolve(folder, XDR_PATH);
  const notebook = JSON.parse(readFileSync(notebookFile, "utf8")) as JsonObject;
  const knots = obj(obj(notebook["metadata"])["knots"]);
  const record = obj(obj(obj(knots["requests"])["alerts_v2"])["record"]);
  const committedByAnEarlierRun = str(obj(record["kind"])["const"]) === "incident";
  if (committedByAnEarlierRun) {
    pushContent();
    return;
  }
  expect(record["kind"], "v2 maps every alert as an alert").toEqual({ const: "alert" });
  record["kind"] = { const: "incident" };
  writeFileSync(notebookFile, `${JSON.stringify(notebook, null, 1)}\n`);
  const edits: [string, string, string][] = [
    [
      "tests/test_bronze_defender_xdr.py",
      'assert record_field(done, "kind") == ["alert", "alert"]',
      'assert record_field(done, "kind") == ["incident", "incident"]',
    ],
    [
      "scenarios/bronze-defender-xdr/credential-theft-alert.yaml",
      "kinds: [alert]",
      "kinds: [incident]",
    ],
    [
      "scenarios/bronze-defender-xdr/alert-sent-again-is-read-once.yaml",
      "kinds: [alert]",
      "kinds: [incident]",
    ],
  ];
  for (const [file, from, to] of edits) {
    const path = resolve(folder, file);
    const text = readFileSync(path, "utf8");
    expect(text.includes(from), `${file} names the kind`).toBe(true);
    writeFileSync(path, text.replace(from, to));
  }
  commitAsAdmin1(BROKEN_V3, [
    `capabilities/detection/${XDR_PATH}`,
    ...edits.map(([file]) => `capabilities/detection/${file}`),
  ]);
  pushContent();
}

test.beforeAll(async ({ browser }) => {
  test.setTimeout(30 * MINUTE);
  await test.step("the demo's first real changes (CN-031, NB-051): PROD's Defender XDR in Graph's shape, both versions 2 committed and deployed to TEST by admin1 with his justification; on a rerun on the same world both exist and nothing is committed or deployed again", async () => {
    await stageDemoChanges(client(await admin1(browser), "admin1"));
  });
});

test("the Defender XDR flow links to the request that fetches the alerts", async ({ browser }) => {
  const page = await admin1(browser);
  await page.goto(`/admin/flows/${XDR}`);
  const input = main(page).getByText("Input:").locator("xpath=..");
  await expect(input).toContainText("GET …/alerts_v2");
  await expect(input).toContainText("Next-link paging");
  await input.getByRole("link", { name: new RegExp(`^connector ${XDR} v\\d+`) }).click();
  /**
   * The old connector URL redirects to the notebook that continues it, which shows the
   * connector page in place (NB-070, ADR 0021 section 8). The redirect waits for the API's
   * mapping, so the old URL only shows for a moment (BD-011).
   */
  const notebookThatContinuesIt = new RegExp(`${notebookPage(XDR_INTAKE)}\\?connector=${XDR}$`);
  await expect(page).toHaveURL(notebookThatContinuesIt);
  const calls = main(page).getByRole("region", { name: "How KNOTS calls it" });
  const requests = calls.getByRole("table", { name: "Named requests" });
  const alerts = requests.getByRole("row").filter({ hasText: "alerts_v2" });
  await expect(alerts).toContainText("GET …/alerts_v2");
  await expect(alerts).toContainText("Read");
  await expect(alerts).toContainText(/Next-link paging/);
  await test.step("never a secret, a reference value or the instance's base URL path", async () => {
    await expect(calls).toContainText("(mapped)");
    await expect(calls).not.toContainText("api-token/");
  });
  await test.step("the base path shows only inside the committed YAML, never in the request table", async () => {
    await expect(requests).not.toContainText("/graph/defender-xdr/v1.0");
  });
});

test("admin1 deployed bronze-defender-xdr v2 with a justification and cannot promote it", async ({
  browser,
}) => {
  const page = await admin1(browser);
  const me = client(page, "admin1");
  await openNotebookVersion(page, XDR_INTAKE, 2);
  /** A rerun on the same world: v2 is in PROD already, promoted by another admin. */
  const rerunWithV2InProd = (await statusOf(me, XDR_INTAKE, 2)) !== "in_test";
  if (rerunWithV2InProd) {
    expect(str((await versionOf(me, XDR_INTAKE, 2))["promotedBy"])).not.toBe("admin1");
    return;
  }
  const card = versionCard(page, "TEST v2");
  await expect(card).toContainText(/Author\s*admin1/);
  await expect(card).toContainText(/Deployed by\s*admin1/);
  await expect(card).toContainText("Defender XDR is read as the Graph security API answers it");
  await test.step("the read changed: the structural diff of the declared requests names alerts_v2", async () => {
    await page.goto(`${notebookPage(XDR_INTAKE)}?view=diff&from=1&to=2`);
    await expect(
      main(page).getByRole("table", { name: "Changed requests" }).getByRole("row").filter({
        hasText: "alerts_v2",
      }),
    ).not.toHaveCount(0);
  });
  await openNotebookVersion(page, XDR_INTAKE, 2);
  const promote = promoteButtonOf(page, 2);
  await expect(promote).toBeDisabled();
  await expect(promote).toHaveAccessibleDescription(
    /The author does not promote their own version\..*Another platform admin promotes it\./,
  );
  await test.step("the server says the same, whatever the page shows", async () => {
    const version = await versionOf(me, XDR_INTAKE, 2);
    const refused = await page.request.post(`/api/v1${versionBase(XDR_INTAKE, 2)}/promote-prod`, {
      data: {
        commitSha: str(version["commitSha"]),
        notebookSha256: str(version["notebookSha256"]),
        testSha256: str(version["testSha256"]),
        requestsSha256: str(version["requestsSha256"]),
        reviewedShadowRunIds: [],
        justification: "admin1 tries to promote his own version in the e2e run.",
        restorePrevious: "allowed",
        note: "own version",
      },
    });
    expect([403, 409]).toContain(refused.status());
    expect(JSON.stringify(await refused.json())).toContain("own_commit");
    expect(await statusOf(me, XDR_INTAKE, 2)).toBe("in_test");
  });
});

test("the read shadow of bronze-defender-xdr v2 shows only same, admin2 promotes it", async ({
  browser,
}) => {
  test.setTimeout(30 * MINUTE);
  const page = await admin2(browser);
  const me = client(page, "admin2");
  if ((await statusOf(me, XDR_INTAKE, 2)) !== "in_prod") {
    await probeAlerts(18);
    const shown =
      await test.step("the shadow windows of v2: at least 3 polls, alerts compared, nothing but `same`", async () => {
        let reads = "";
        await expect
          .poll(
            async () => {
              const sum = sumReads(await readShadows(me, XDR_INTAKE, 2));
              reads = `polls ${String(sum.polls)}, same ${String(sum.same)}, other ${String(sum.other)}`;
              return sum.polls >= 3 && sum.same > 0;
            },
            { message: "a completed read shadow with alerts", timeout: 20 * MINUTE },
          )
          .toBe(true);
        expect(sumReads(await readShadows(me, XDR_INTAKE, 2)).other, reads).toBe(0);
        return reads;
      });
    await gateOpens(page, XDR_INTAKE, 2, 15 * MINUTE);
    const shadow = versionCard(page, "TEST v2")
      .getByRole("region", { name: "Promotion checklist" })
      .getByRole("listitem")
      .filter({ hasText: "Shadow against PROD" });
    await expect(shadow).toContainText("passed");
    await expect(shadow).toContainText(/\d+ of \d+ ticks reviewed/);
    expect(shown).not.toBe("");
    await promoteInUi(page, me, XDR_INTAKE, 2, PROMOTION_V2);
  }
  const promoted = await versionOf(me, XDR_INTAKE, 2);
  expect(str(promoted["promotedBy"])).toBe("admin2");
});

test("the canary round of bronze-defender-xdr v2 passes", async ({ browser }) => {
  test.setTimeout(25 * MINUTE);
  const round = await notebookRound(
    client(await auditor(browser), "auditor1"),
    XDR_INTAKE,
    2,
    "promotion",
    10 * MINUTE,
  );
  expect(str(round["status"]), "the round of v2").toBe("passed");
  expect(round["degraded"]).toBe(false);
  const statuses = await flowCanaries(await admin2(browser), round);
  expect(
    statuses.every((s) => s === "passed"),
    statuses.join(", "),
  ).toBe(true);
});

test("sbrunner approves the Act notebook of endpoint.isolate v2 as the owner team, admin2 promotes it", async ({
  browser,
}) => {
  test.setTimeout(20 * MINUTE);
  const lead = await admin2(browser);
  const me = client(lead, "admin2");
  if ((await statusOf(me, ISOLATE_ACT, 2)) !== "in_prod") {
    const owner = await sbrunner(browser);
    await openNotebookVersion(owner, ISOLATE_ACT, 2);
    await expect(main(owner)).toContainText(
      "You review this version as the owner team. Platform admins deploy and promote it.",
    );
    await expect(main(owner).getByRole("button", { name: /^Promote to PROD/ })).toHaveCount(0);
    await test.step("every change of an Act notebook needs the owner team (ADR 0021 section 6)", async () => {
      const before = await gate(me, ISOLATE_ACT, 2);
      expect(before["ownerApprovalRequired"]).toBe(true);
      if (check(before, "owner_approval")["passed"] !== true) {
        await approveOwnerInUi(
          owner,
          ISOLATE_ACT,
          2,
          "CISO office: isolates only a machine its name finds exactly once.",
        );
      }
    });
    await gateOpens(lead, ISOLATE_ACT, 2, 15 * MINUTE);
    await promoteInUi(lead, me, ISOLATE_ACT, 2, PROMOTION_SCRIPT);
  }
  await test.step("the owner approval is in the audit trail, polled: the audit writer chains the outbox a few seconds after the step (LY-040: read once, this raced it on a loaded host)", async () => {
    await expect
      .poll(
        async () =>
          (await records(await auditor(browser), "notebook.owner_approved"))
            .map(payload)
            .some(
              (p) =>
                str(p["notebookId"]) === "detection/act-defender-endpoint-endpoint-isolate" &&
                num(p["version"]) === 2,
            ),
        { message: "the owner approval is in the audit trail", timeout: 2 * MINUTE },
      )
      .toBe(true);
  });
  expect(str((await versionOf(me, ISOLATE_ACT, 2))["promotedBy"])).toBe("admin2");
});

test("the canary of endpoint.isolate v2 on the canary device stays a dry run", async ({
  browser,
}) => {
  test.setTimeout(15 * MINUTE);
  /**
   * The gate table's Act canary (docs/history/notebooks/NOTEBOOKS_BACKLOG.md section 5): a dry-run canary after
   * the promotion, one round, every action a dry run on the canary device.
   */
  const round = await notebookRound(
    client(await auditor(browser), "auditor1"),
    ISOLATE_ACT,
    2,
    "promotion",
    10 * MINUTE,
  );
  expect(str(round["status"])).toBe("passed");
  expect(round["dryRunOnly"]).toBe(true);
  /**
   * The isolate canary. The notebook looks the canary device up and finds no such machine: the
   * product's own answer, before any write (CN-031).
   */
  const isolate = list(round["actions"])
    .map(obj)
    .find((a) => str(a["actionId"]) === "endpoint.isolate");
  expect(str(isolate?.["outcome"]), "the isolate canary").toMatch(/^(entity_unknown|would_act)$/);
});

test("a real isolation on SEC-INC-48213 still needs its approval and records v2", async ({
  browser,
}) => {
  test.setTimeout(10 * MINUTE);
  const analyst = await people.page(browser, "rkeller");
  await analyst.goto(`/tickets/${INCIDENT}`);
  await expect(analyst.getByRole("heading", { level: 1 })).toHaveText(
    "Malware contained on LAPTOP-ZH-0412",
  );
  const actions = analyst.getByRole("region", { name: "Actions", exact: true });
  await actions.getByRole("button", { name: "All actions…" }).click();
  await analyst
    .getByRole("dialog", { name: "All actions" })
    .getByRole("button", { name: /^Isolate device/ })
    .click();
  const form = analyst.getByRole("region", { name: "Run: Isolate device" });
  await expect(form).toContainText("High risk");
  await form.getByRole("textbox", { name: "Devices" }).fill(LAPTOP);
  await form.getByRole("textbox", { name: "Comment" }).fill("CN-040 e2e: contain the laptop.");
  await form.getByRole("button", { name: "Preview targets (dry run)" }).click();
  await expect(form.getByRole("region", { name: "Dry-run preview" })).toContainText(
    "The run would affect 1 target",
  );
  await form.getByRole("checkbox", { name: /I reviewed the 1 target/ }).check();
  await form.getByRole("button", { name: "Request approval" }).click();

  type Run = JsonObject;
  const runs = async (): Promise<Run[]> =>
    list(await api(analyst, `/tickets/${INCIDENT}/action-runs`))
      .map(obj)
      .filter((r) => str(r["actionId"]) === "endpoint.isolate" && r["dryRun"] === false);
  let waiting: Run | undefined;
  await expect
    .poll(async () => {
      waiting = (await runs()).find((r) => str(r["status"]) === "waiting_for_approval");
      return waiting !== undefined;
    })
    .toBe(true);
  await test.step("planned on the version in force: v2 of the Act notebook (NB-050: the real isolation runs the PROD Act notebook, as a script)", async () => {
    expect(num(waiting?.["plannedConnectorVersion"])).toBe(2);
  });

  const approver = await people.page(browser, "msteiner");
  await approver.goto("/approvals");
  const item = approver
    .getByRole("region", { name: "Waiting for a decision" })
    .getByRole("article")
    .filter({ hasText: "Isolate device" })
    .filter({ hasText: INCIDENT })
    .first();
  await expect(item).toContainText("High risk");
  await item.getByRole("textbox", { name: /^Note/ }).fill("Contain it, the device is known.");
  await item.getByRole("button", { name: /^Approve/ }).click();
  await expect(approver.getByRole("status").filter({ hasText: "You approved" })).toBeVisible();

  const id = str(waiting?.["id"]);
  let done: Run | undefined;
  await expect
    .poll(
      async () => {
        done = (await runs()).find((r) => str(r["id"]) === id);
        return str(done?.["status"]);
      },
      { timeout: 3 * MINUTE },
    )
    .toMatch(/^(succeeded|failed)$/);
  expect(str(done?.["status"]), JSON.stringify(done?.["result"])).toBe("succeeded");
  expect(str(done?.["approvedBy"])).toBe("msteiner");
  expect(num(done?.["connectorVersion"])).toBe(2);
  expect(str(done?.["implementation"])).toBe("script");
});

test("bronze-defender-xdr v3 breaks the canary, is degraded and admin1 rolls it back", async ({
  browser,
}) => {
  test.setTimeout(45 * MINUTE);
  const author = await admin1(browser);
  const promoter = await admin2(browser);
  const authorApi = client(author, "admin1");
  const promoterApi = client(promoter, "admin2");
  expect(
    await prodVersion(authorApi, XDR_INTAKE),
    "needs v2 in PROD (above)",
  ).toBeGreaterThanOrEqual(2);

  commitBrokenVersion();
  const newestNumber = async () =>
    (await notebookVersions(authorApi, XDR_INTAKE)).reduce(
      (n, v) => Math.max(n, num(v["version"])),
      0,
    );
  if ((await newestNumber()) <= 2) {
    await test.step("NB-070: Platform › Capabilities syncs flows, connectors and notebooks", async () => {
      await author.goto("/admin/capabilities");
      await main(author).getByRole("button", { name: "Sync from repository" }).click();
      await expect(main(author).getByText(/new notebook versions? registered/)).toBeVisible({
        timeout: 60_000,
      });
    });
  }
  let broken = 0;
  await expect
    .poll(
      async () => {
        broken = await newestNumber();
        return broken > 2 ? await statusOf(authorApi, XDR_INTAKE, broken) : "";
      },
      { message: "v3 past its sync checks", timeout: 10 * MINUTE },
    )
    .toMatch(/^(validated|in_test|in_prod|degraded|retired)$/);

  if ((await statusOf(authorApi, XDR_INTAKE, broken)) === "validated") {
    await test.step("the worker's tests of the version run after the sync: Deploy is refused until they passed (test_insufficient), then admin1 deploys it", async () => {
      await expect
        .poll(
          async () => {
            const v = await versionOf(authorApi, XDR_INTAKE, broken);
            return obj(v["testReport"])["passed"] === true;
          },
          { message: "the test of v3 passed", timeout: 10 * MINUTE },
        )
        .toBe(true);
      await deployInUi(author, XDR_INTAKE, broken, JUSTIFICATION_V3, "NB-071 e2e");
    });
  }
  if ((await statusOf(authorApi, XDR_INTAKE, broken)) === "in_test") {
    await test.step("the read shadow names what changed: the event's kind; the gate opens once it has its reviewed ticks and every check finished", async () => {
      await expect
        .poll(async () => sumReads(await readShadows(promoterApi, XDR_INTAKE, broken)).polls, {
          message: "three read shadow polls of v3",
          timeout: 15 * MINUTE,
        })
        .toBeGreaterThanOrEqual(3);
      await gateOpens(promoter, XDR_INTAKE, broken, 15 * MINUTE);
      await promoteInUi(promoter, promoterApi, XDR_INTAKE, broken, PROMOTION_V3);
    });
  }

  /** The flow canaries of the promotion fail: the flow ignores what is not an alert. */
  const round = await notebookRound(
    client(await auditor(browser), "auditor1"),
    XDR_INTAKE,
    broken,
    "promotion",
    10 * MINUTE,
  );
  await flowCanaries(promoter, round);
  await expect
    .poll(() => statusOf(authorApi, XDR_INTAKE, broken), {
      message: `v${String(broken)} is marked degraded by its canary`,
      timeout: 10 * MINUTE,
    })
    .toMatch(/^(degraded|retired)$/);
  let degraded: JsonObject | undefined;
  await expect
    .poll(
      async () => {
        degraded = (await records(await auditor(browser), "notebook.degraded"))
          .map(payload)
          .find(
            (p) =>
              str(p["notebookId"]) === "detection/bronze-defender-xdr" &&
              num(p["version"]) === broken,
          );
        return degraded !== undefined;
      },
      { message: "the degradation is in the audit trail", timeout: 2 * MINUTE },
    )
    .toBe(true);
  expect(str(degraded?.["source"]), "degraded by the canary").toBe("canary");

  await test.step("admin1 rolls back in one click: to v2, the immediately previous PROD version", async () => {
    if ((await statusOf(authorApi, XDR_INTAKE, broken)) === "degraded") {
      await rollbackInUi(
        author,
        XDR_INTAKE,
        broken,
        2,
        "The canary of the Defender XDR flow failed on v3.",
      );
    }
    await expect.poll(() => prodVersion(authorApi, XDR_INTAKE)).toBe(2);
    expect(await statusOf(authorApi, XDR_INTAKE, broken)).toBe("retired");
  });
  const back = await notebookRound(
    client(await auditor(browser), "auditor1"),
    XDR_INTAKE,
    2,
    "rollback",
    10 * MINUTE,
  );
  const statuses = await flowCanaries(promoter, back);
  expect(
    statuses.every((s) => s === "passed"),
    statuses.join(", "),
  ).toBe(true);
});

test("pfrei stops a connector at once, sees the banner and cannot resume it", async ({
  browser,
}) => {
  test.setTimeout(5 * MINUTE);
  const lead = await pfreiAsLead(browser);
  await lead.goto(`/admin/connectors/${STOPPED}`);
  const banner = main(lead).getByText(`${STOPPED} is stopped: KNOTS sends nothing to it.`);
  const stop = main(lead).getByRole("button", { name: "Stop at once" });
  await expect(banner.or(stop).first()).toBeVisible();
  if ((await banner.count()) === 0) {
    await test.step("the SOC lead marks degraded and stops, nothing else", async () => {
      await expect(main(lead).getByRole("button", { name: "Roll back", exact: false })).toHaveCount(
        0,
      );
      await stop.click();
      await reasonDialog(
        lead,
        `Stop ${STOPPED} at once`,
        "Stop at once",
        "CN-040 e2e: suspected misuse.",
      );
    });
  }
  await expect(banner).toBeVisible();
  await expect(main(lead)).toContainText("Stopped by pfrei");
  await expect(main(lead).getByRole("button", { name: "Resume" })).toBeDisabled();
  await expect(main(lead)).toContainText("You stopped this connector: another person resumes it.");
  await lead.goto("/admin/connectors");
  await expect(
    main(lead).getByText(`${STOPPED} is stopped: KNOTS sends nothing to it.`),
  ).toBeVisible();
  await test.step("the server refuses pfrei's resume as well", async () => {
    const open = obj((await definition(lead, STOPPED))["stopped"]);
    const refused = await lead.request.post(`/api/v1/connectors/${STOPPED}/resume`, {
      data: { stopActivationId: str(open["activationId"]), reason: "pfrei tries to resume" },
    });
    expect(refused.status()).toBe(403);
  });

  await test.step("another person resumes it", async () => {
    const other = await admin1(browser);
    await other.goto(`/admin/connectors/${STOPPED}`);
    await main(other).getByRole("button", { name: "Resume" }).click();
    await reasonDialog(
      other,
      `Resume ${STOPPED}`,
      "Resume",
      "Checked with the SOC lead: no misuse.",
    );
    await expect(main(other).getByText(`${STOPPED} is stopped`)).toHaveCount(0);
  });
  await test.step("pfrei works as SOC L2 again (10-roles starts from her default role)", async () => {
    await deactivateRole(lead, "soc_lead");
  });
});

test("auditor1 reads the evidence of bronze-defender-xdr v2, with no control to change it", async ({
  browser,
}) => {
  const page = await auditor(browser);
  await test.step("NB-070: the connectors list is Platform › Capabilities", async () => {
    await page.goto("/admin/connectors");
    await expect(page).toHaveURL(/\/admin\/capabilities$/);
    await expect(main(page)).toContainText("Read only: you can see connectors");
    await expect(main(page).getByRole("button", { name: "Sync from repository" })).toHaveCount(0);
  });
  await page.goto(notebookPage(XDR_INTAKE));
  await expect(main(page).getByRole("heading", { level: 1 })).toContainText(XDR_FILE);
  for (const name of ["Promote to PROD…", "Deploy to TEST…", "Stop at once…", "Mark degraded…"]) {
    await expect(main(page).getByRole("button", { name })).toHaveCount(0);
  }
  await page.goto(`${notebookPage(XDR_INTAKE)}?view=evidence&version=2`);
  await expect(page.getByRole("heading", { level: 1 })).toContainText(
    `Evidence of ${XDR_FILE} version 2`,
  );
  await expect(main(page)).toContainText("Reading this bundle is recorded in the audit trail.");
  await expect(main(page)).toContainText(
    "Defender XDR is read as the Graph security API answers it",
  );
  const bundle = main(page).getByRole("region", { name: "Evidence of version 2" });
  for (const section of ["Approvals", "Shadow runs", "Canary runs"]) {
    await expect(
      bundle.getByRole("term").filter({ hasText: new RegExp(`^${section}$`) }),
    ).toBeVisible();
  }
  await expect(bundle).toContainText(/Promoted by\s*admin2/);
  await expect(main(page).getByRole("button", { name: "Download as JSON" })).toBeVisible();
  await expect
    .poll(async () =>
      (await records(page, "notebook.evidence_read")).some((r) => str(r["actorId"]) === "auditor1"),
    )
    .toBe(true);
});

test("every connector.* and notebook.* step of the run is in the audit trail", async ({
  browser,
}) => {
  const page = await auditor(browser);
  /**
   * The connector definitions' baseline (health, describe, fallback) and the code-era
   * emergency stop of step 5 stay connector steps.
   */
  const connectorSteps = [
    "connector.baseline_activated",
    "connector.emergency_stopped",
    "connector.resumed",
  ];
  /** The demo's changes are notebook versions since NB-060 (ND13, NB-051). */
  const notebookSteps = [
    "notebook.baseline_activated",
    "notebook.versions_synced",
    "notebook.deployed_to_test",
    "notebook.owner_approved",
    "notebook.promoted_to_prod",
    "notebook.canaries_run",
    "notebook.degraded",
    "notebook.rolled_back",
    "notebook.evidence_read",
  ];
  const expected = [...connectorSteps, ...notebookSteps];
  await test.step("every action of the run has an audit record (the audit writer chains the outbox every 2 s)", async () => {
    await expect
      .poll(
        async () => {
          const missing: string[] = [];
          for (const action of expected) {
            if ((await records(page, action)).length === 0) missing.push(action);
          }
          return missing;
        },
        { message: "actions of the run without an audit record", timeout: 30_000 },
      )
      .toEqual([]);
  });
  await test.step("no step of the life cycle is an activity entry (BD-001): the records name no work item, only the notebook version (a promotion) or the notebook (a rollback, NB-015)", async () => {
    for (const [action, resource] of [
      ["notebook.promoted_to_prod", /^notebook_version:/],
      ["notebook.rolled_back", /^notebook:/],
    ] as const) {
      for (const record of await records(page, action)) {
        expect(str(record["resource"])).toMatch(resource);
      }
    }
  });
  await test.step("the rollback of step 4 is admin1's (18-capabilities no longer checks it, BD-014)", async () => {
    expect(
      (await records(page, "notebook.rolled_back")).some((r) => str(r["actorId"]) === "admin1"),
      "admin1's rollback is in the audit trail",
    ).toBe(true);
  });
});

import { expect, test, type Browser, type Page } from "@playwright/test";

import { signIn } from "../operators/session";
import { answerKeycloak } from "../src/auth";
import { stageDemoChanges, WORLD_URL, worldAdminToken } from "../src/changes";
import { uvRun } from "../src/cli";
import {
  type Client,
  ISOLATE_ACT,
  type JsonObject,
  type NotebookRef,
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
  readShadows,
  records,
  resumeSourceIfStopped,
  statusOf,
  str,
  sumReads,
  version as versionOf,
  versionBase,
  versions,
} from "../src/notebooks";
import {
  approveOwnerInUi,
  gateOpens,
  openNotebookVersion,
  promoteButtonOf,
  promoteInUi,
  versionCard,
} from "../src/notebookUi";
import { cast, saveSession } from "../src/people";
import { activateRole, deactivateRole } from "../src/roles";
import { changesWorld } from "../src/world";

/**
 * Capabilities as data products (NB-071, ADR 0021, docs/history/notebooks/NOTEBOOKS_BACKLOG.md NB-071's story),
 * in the web app with each person's own session:
 *
 *  1. The user's question: Platform › Capabilities › Detection shows the data contract,
 *     the pipeline in three columns (Bronze, Silver, Gold), Defender XDR's Bronze card and
 *     its `bronze-defender-xdr` notebook with its declared `alerts_v2` request.
 *  2. admin1 deploys bronze-defender-xdr v2 with a justification (NB-051's change); the
 *     read shadow against PROD shows only `same`; admin2 promotes it; the canary passes.
 *  3. sbrunner (CISO office) approves the Act notebook of endpoint.isolate v2 as the owner
 *     team; admin2 promotes it.
 *  4. admin1 cannot promote a version of his own, in the page and in the API.
 *  5. pfrei (SOC lead) stops defender-endpoint at once and cannot resume it; admin1 does.
 *  6. auditor1 reads the evidence of both versions 2, with no control to change anything.
 *  7. admin1 opens a draft on the edit page and discards it (ADR 0022).
 *  8. Every old Sources, Flows and Connectors URL redirects to its new page.
 *  9. Every notebook.*, source.* and capability.* event this spec and the live reset make
 *     is in the audit trail, and vs-audit verify is OK. notebook.degraded and
 *     notebook.rolled_back are 08-connectors' own (its step 4) and checked there (BD-014).
 *
 * Steps 2 and 3 are the same life cycle as 08-connectors (sections 2 and 3), which runs
 * first in the full suite: when it has promoted the versions, this spec reads what it left
 * (the gate's evidence, the people, the audit trail) instead of promoting again; run alone
 * on a fresh reset it makes every step itself and passes without 08-connectors (BD-014). Needs the live reset (docs/runbook.md 2.1) and,
 * for the mock world's admin routes, VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE and
 * VIBESOAR_MOCK_WORLD_URL, as 08-connectors. Changes the world for good: a fresh reset.
 */
const people = cast();
changesWorld(
  "Defender XDR native in the mock world's PROD",
  "detection/bronze-defender-xdr v2 and the endpoint.isolate Act v2 in PROD (unless 08-connectors promoted them first)",
  "defender-endpoint stopped by pfrei and resumed by admin1",
);
let sbrunnerPage: Page | undefined;
test.afterAll(async ({ browser }) => {
  await resumeEndpointForTheNextFile(browser);
  await sbrunnerPage?.context().close();
  await people.close();
});

const MINUTE = 60_000;
const NB = "/admin/capabilities/detection/notebooks";
const ENDPOINT = "defender-endpoint";
const ENDPOINT_INTAKE: NotebookRef = { capability: "detection", stem: "bronze-defender-endpoint" };
/** Sandbox's Gold stays in TEST by design (NB-060: no Gold consumer until NB-092). */
const SANDBOX_GOLD: NotebookRef = { capability: "sandbox", stem: "gold" };
const XDR_ID = "detection/bronze-defender-xdr";
const ACT_ID = "detection/act-defender-endpoint-endpoint-isolate";

function main(page: Page) {
  return page.getByRole("main");
}

async function as(browser: Browser, user: "admin1" | "admin2" | "auditor1"): Promise<Page> {
  return people.page(browser, user);
}

function client(page: Page, who: string): Client {
  return pageClient(page, who);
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
    justification: "NB-071 e2e: emergency stop of a source as SOC lead",
    reauthenticate: (p) => answerKeycloak(p, "pfrei"),
  });
  if (steppedUp) await saveSession(person.context, "pfrei");
  return person.page;
}

/**
 * FT-003: defender-endpoint runs again for the next file, also when step 5 failed before
 * admin1's resume (admin1 never stopped it, so he may resume it).
 */
async function resumeEndpointForTheNextFile(browser: Browser): Promise<void> {
  await resumeSourceIfStopped(
    client(await as(browser, "admin1"), "admin1"),
    "detection",
    ENDPOINT,
    "FT-003 e2e: the stop of this spec ends with it; the endpoint connection runs again.",
  );
}

/**
 * No wait for the page's first read of the connector definitions (FT-094): a stop clicked
 * while that read is still out shows "Stopped by" and its Resume control at once, since
 * the stop cancels the read in flight and reads again (FT-003's invalidate fix).
 */
async function openTheSourceAtOnce(page: Page): Promise<void> {
  await page.goto(notebookPage(ENDPOINT_INTAKE));
}

/** The audit record of one step of a notebook version, by its event type. */
async function stepRecord(
  reader: Client,
  action: string,
  notebook: string,
  n: number,
): Promise<JsonObject | undefined> {
  return (await records(reader, action)).find((r) => {
    const p = payload(r);
    return str(p["notebookId"]) === notebook && num(p["version"]) === n;
  });
}

/** Synthetic PROD alerts for the read shadow to compare (as 08-connectors, CN-031). */
async function probeAlerts(count: number): Promise<void> {
  const token = worldAdminToken();
  for (let i = 0; i < count; i += 1) {
    const response = await fetch(`${WORLD_URL}/_world/prod/inject`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        events: [
          {
            product: "defender-xdr",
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

test.beforeAll(async ({ browser }) => {
  test.setTimeout(30 * MINUTE);
  await test.step("NB-051's changes in TEST (made by 08-connectors first in a full run)", async () => {
    await stageDemoChanges(client(await as(browser, "admin1"), "admin1"));
  });
});

test("Detection: the data contract, three columns, Defender XDR's card and its alerts_v2 request", async ({
  browser,
}) => {
  const page = await as(browser, "admin1");
  await page.goto("/admin/capabilities");
  await expect(main(page).getByRole("heading", { level: 1, name: "Capabilities" })).toBeVisible();
  await main(page).getByRole("link", { name: "Detection", exact: true }).click();
  await expect(page).toHaveURL(/\/admin\/capabilities\/detection$/);
  await expect(main(page).getByRole("heading", { level: 1 })).toHaveText("Detection");

  await test.step("what data Detection needs: its Gold datasets with their fields (the data contract)", async () => {
    const contract = main(page).getByRole("region", { name: "Data contract", exact: true });
    await expect(contract.getByRole("table", { name: /^Fields of / }).first()).toBeVisible({
      timeout: 20_000,
    });
    await expect(contract).toContainText("Fields of alerts");
  });

  const link =
    await test.step("where Defender is fetched: the pipeline's three columns, Defender XDR's Bronze card", async () => {
      const pipeline = main(page).getByRole("region", { name: "Pipeline", exact: true });
      await expect(pipeline.getByRole("heading", { level: 3 })).toHaveText([
        "Bronze",
        "Silver",
        "Gold",
      ]);
      const xdr = pipeline
        .getByRole("region", { name: "Bronze", exact: true })
        .getByRole("article", { name: "Microsoft Defender XDR" });
      await expect(xdr).toContainText(/last item|no item yet/);
      const notebookLink = xdr.getByRole("link", { name: "bronze-defender-xdr.ipynb" });
      await expect(notebookLink).toHaveAttribute("href", `${NB}/bronze-defender-xdr`);
      await expect(pipeline.getByRole("link", { name: "silver-defender-xdr.ipynb" })).toBeVisible();
      return notebookLink;
    });

  await test.step("its notebook: sealed in Bronze first, and the one request that fetches the alerts", async () => {
    await link.click();
    await expect(main(page).getByRole("heading", { level: 1 })).toHaveText(
      "bronze-defender-xdr.ipynb",
    );
    await expect(main(page)).toContainText(
      "Every item the broker receives is sealed in Bronze before the notebook sees it.",
    );
    const requests = main(page).getByRole("table", { name: "The requests this notebook may send" });
    const alerts = requests.getByRole("row").filter({ hasText: "alerts_v2" });
    await expect(alerts).toHaveCount(1);
    await expect(alerts).toContainText("GET");
    await expect(alerts).toContainText("/alerts_v2");
    await expect(alerts).toContainText("read");
    await test.step("templates only: never a secret or the instance's base URL", async () => {
      await expect(requests).not.toContainText("api-token/");
      await expect(requests).not.toContainText("/graph/defender-xdr/v1.0");
    });
  });
});

test("admin1 deployed bronze-defender-xdr v2 with a justification", async ({ browser }) => {
  const page = await as(browser, "admin1");
  const me = client(page, "admin1");
  const v2 = await versionOf(me, XDR_INTAKE, 2);
  expect(str(v2["author"])).toBe("admin1");
  expect(str(v2["deployedBy"])).toBe("admin1");
  await openNotebookVersion(page, XDR_INTAKE, 2);
  const card = main(page)
    .getByRole("region", { name: "Versions", exact: true })
    .getByRole("article", { name: /^(TEST|PROD) v2$/ });
  await expect(card).toContainText(/Deployed by\s*admin1/);
  await expect(card).toContainText("Defender XDR is read as the Graph security API answers it");
  await test.step("the deploy is one audit record with its justification (BD-001)", async () => {
    await expect
      .poll(async () => {
        const found = await stepRecord(
          client(await as(browser, "auditor1"), "auditor1"),
          "notebook.deployed_to_test",
          XDR_ID,
          2,
        );
        return found === undefined ? "" : str(found["actorId"]);
      })
      .toBe("admin1");
  });
});

test("the read shadow of v2 shows only same; admin2 promotes it", async ({ browser }) => {
  test.setTimeout(30 * MINUTE);
  const page = await as(browser, "admin2");
  const me = client(page, "admin2");
  if ((await statusOf(me, XDR_INTAKE, 2)) === "in_test") {
    await probeAlerts(18);
    await expect
      .poll(
        async () => {
          const sum = sumReads(await readShadows(me, XDR_INTAKE, 2));
          return sum.polls >= 3 && sum.same > 0;
        },
        { message: "a completed read shadow with alerts", timeout: 20 * MINUTE },
      )
      .toBe(true);
    await gateOpens(page, XDR_INTAKE, 2, 15 * MINUTE);
    await promoteInUi(
      page,
      me,
      XDR_INTAKE,
      2,
      "Defender XDR read in Graph's own shape; the read shadow found every PROD alert unchanged.",
    );
  }
  await test.step("what the promotion reviewed: completed read shadow windows, nothing but `same`", async () => {
    const sum = sumReads(await readShadows(me, XDR_INTAKE, 2));
    expect(sum.polls, "polls of the read shadow").toBeGreaterThanOrEqual(3);
    expect(sum.same).toBeGreaterThan(0);
    expect(sum.other, "changed, new, missing and errors").toBe(0);
  });
  expect(str((await versionOf(me, XDR_INTAKE, 2))["promotedBy"])).toBe("admin2");
  const audit = client(await as(browser, "auditor1"), "auditor1");
  const promoted = await stepRecord(audit, "notebook.promoted_to_prod", XDR_ID, 2);
  expect(str(promoted?.["actorId"])).toBe("admin2");
  const reviewed = list(payload(promoted ?? {})["reviewedShadowRunIds"]).map(str);
  expect(reviewed.length, "the promotion names the shadow runs it reviewed").toBeGreaterThan(0);
});

test("the canary round of bronze-defender-xdr v2 passes", async ({ browser }) => {
  test.setTimeout(15 * MINUTE);
  const reader = client(await as(browser, "auditor1"), "auditor1");
  const round = await notebookRound(reader, XDR_INTAKE, 2, "promotion", 10 * MINUTE);
  expect(str(round["status"])).toBe("passed");
  const wanted = new Set(list(round["flowRunIds"]).map(str));
  expect(wanted.size, "the round runs the canaries of Defender XDR's flows").toBeGreaterThan(0);
  const admin = client(await as(browser, "admin2"), "admin2");
  await expect
    .poll(
      async () => {
        const runs = list(await admin.get("/canary/runs?limit=200"))
          .map(obj)
          .filter((r) => wanted.has(str(r["id"])));
        return runs.length === wanted.size ? runs.map((r) => str(r["status"])) : [];
      },
      { message: "the flow canaries of the round pass", timeout: 10 * MINUTE },
    )
    .toEqual([...wanted].map(() => "passed"));
});

test("sbrunner approves the Act v2 as the owner team, admin2 promotes it", async ({ browser }) => {
  test.setTimeout(20 * MINUTE);
  const lead = await as(browser, "admin2");
  const me = client(lead, "admin2");
  if ((await statusOf(me, ISOLATE_ACT, 2)) === "in_test") {
    const owner = await sbrunner(browser);
    await openNotebookVersion(owner, ISOLATE_ACT, 2);
    await expect(main(owner)).toContainText("You review this version as the owner team.");
    await expect(main(owner).getByRole("button", { name: /^Promote to PROD/ })).toHaveCount(0);
    const before = await gate(me, ISOLATE_ACT, 2);
    expect(before["ownerApprovalRequired"], "every Act change needs the owner team").toBe(true);
    if (check(before, "owner_approval")["passed"] !== true) {
      await test.step("not yet approved: admin2 cannot promote it", async () => {
        await openNotebookVersion(lead, ISOLATE_ACT, 2);
        await expect(promoteButtonOf(lead, 2)).toBeDisabled();
      });
      await approveOwnerInUi(
        owner,
        ISOLATE_ACT,
        2,
        "CISO office (owner team): isolates only a machine its name finds exactly once.",
      );
    }
    await gateOpens(lead, ISOLATE_ACT, 2, 15 * MINUTE);
    await promoteInUi(
      lead,
      me,
      ISOLATE_ACT,
      2,
      "endpoint.isolate looks the machine up by name; the CISO office approved it as owner.",
    );
  }
  await expect
    .poll(
      async () =>
        str(
          (
            await stepRecord(
              client(await as(browser, "auditor1"), "auditor1"),
              "notebook.owner_approved",
              ACT_ID,
              2,
            )
          )?.["actorId"],
        ),
      { message: "the owner approval is in the audit trail", timeout: 2 * MINUTE },
    )
    .toBe("sbrunner");
  const v2 = await versionOf(me, ISOLATE_ACT, 2);
  expect(str(v2["promotedBy"])).toBe("admin2");
  expect([str(v2["author"]), str(v2["deployedBy"])]).not.toContain("admin2");
});

test("admin1 cannot promote a version of his own, in the page or the API", async ({ browser }) => {
  const page = await as(browser, "admin1");
  const me = client(page, "admin1");
  /**
   * A version in TEST that admin1 wrote: the demo change while it waits (run alone), and
   * always sandbox's Gold v1, which stays in TEST by design (NB-060).
   */
  const candidates: [NotebookRef, number][] = [[SANDBOX_GOLD, 1]];
  if ((await statusOf(me, XDR_INTAKE, 2)) === "in_test") candidates.unshift([XDR_INTAKE, 2]);
  for (const [ref, n] of candidates) {
    const v = await versionOf(me, ref, n);
    expect(str(v["status"]), `${ref.capability}/${ref.stem} v${String(n)} waits in TEST`).toBe(
      "in_test",
    );
    expect(str(v["author"])).toBe("admin1");
    await openNotebookVersion(page, ref, n);
    await expect(promoteButtonOf(page, n)).toBeDisabled();
    await expect(promoteButtonOf(page, n)).toHaveAccessibleDescription(
      /The author does not promote their own version\./,
    );
    const refused = await page.request.post(`/api/v1${versionBase(ref, n)}/promote-prod`, {
      data: {
        commitSha: str(v["commitSha"]),
        notebookSha256: str(v["notebookSha256"]),
        testSha256: str(v["testSha256"]),
        ...(str(v["requestsSha256"]) === "" ? {} : { requestsSha256: str(v["requestsSha256"]) }),
        reviewedShadowRunIds: [],
        justification: "admin1 tries to promote his own version in the e2e run (NB-071).",
        restorePrevious: "allowed",
        note: "own version",
      },
    });
    expect([403, 409]).toContain(refused.status());
    expect(JSON.stringify(await refused.json())).toContain("own_commit");
    expect(await statusOf(me, ref, n)).toBe("in_test");
  }
  await test.step("both versions 2 were promoted by another platform admin than their author", async () => {
    for (const ref of [XDR_INTAKE, ISOLATE_ACT]) {
      const v = await versionOf(me, ref, 2);
      if (str(v["status"]) === "in_test") continue;
      expect(str(v["promotedBy"]), `${ref.stem} v2`).not.toBe(str(v["author"]));
    }
  });
});

test("pfrei stops defender-endpoint at once and cannot resume it; admin1 resumes it", async ({
  browser,
}) => {
  test.setTimeout(5 * MINUTE);
  const lead = await pfreiAsLead(browser);
  await openTheSourceAtOnce(lead);
  const source = main(lead).getByRole("region", { name: "Source", exact: true });
  const banner = source.getByText(`${ENDPOINT} is stopped: KNOTS sends nothing to it.`);
  const stop = source.getByRole("button", { name: "Stop at once…" });
  await expect(banner.or(stop).first()).toBeVisible({ timeout: 20_000 });
  if ((await banner.count()) === 0) {
    await test.step("the SOC lead stops and marks degraded, nothing else: no promotion, no rollback", async () => {
      await expect(main(lead).getByRole("button", { name: /^Promote to PROD/ })).toHaveCount(0);
      await expect(main(lead).getByRole("button", { name: /^Roll back/ })).toHaveCount(0);
    });
    await stop.click();
    const dialog = lead.getByRole("dialog", { name: `Stop ${ENDPOINT} at once` });
    await dialog
      .getByRole("textbox", { name: /^Justification/ })
      .fill("NB-071 e2e: suspected misuse of the endpoint connection.");
    await dialog.getByRole("button", { name: "Stop at once" }).click();
    await expect(dialog).toHaveCount(0, { timeout: 30_000 });
  }
  await expect(banner).toBeVisible();
  await expect(source).toContainText("Stopped by pfrei");
  await expect(source.getByRole("button", { name: "Resume…" })).toBeDisabled();
  await expect(source).toContainText("You stopped it, so another person resumes it.");
  await test.step("the capability page shows the source stopped too", async () => {
    await lead.goto("/admin/capabilities/detection");
    await expect(
      main(lead)
        .getByRole("region", { name: "Bronze", exact: true })
        .getByRole("article", { name: "Microsoft Defender for Endpoint" }),
    ).toContainText("Stopped");
  });
  await test.step("the server refuses pfrei's resume as well", async () => {
    const definitions = list(await client(lead, "pfrei").get("/connectors/definitions")).map(obj);
    const stopped = obj(definitions.find((d) => str(d["connectorId"]) === ENDPOINT)?.["stopped"]);
    const refused = await lead.request.post(
      `/api/v1/capabilities/detection/sources/${ENDPOINT}/resume`,
      {
        data: {
          stopActivationId: str(stopped["activationId"]),
          justification: "pfrei tries to resume the source she stopped (NB-071 e2e).",
        },
      },
    );
    expect(refused.status()).toBe(403);
  });

  await test.step("another person resumes it", async () => {
    const other = await as(browser, "admin1");
    await other.goto(notebookPage(ENDPOINT_INTAKE));
    const theirs = main(other).getByRole("region", { name: "Source", exact: true });
    await theirs.getByRole("button", { name: "Resume…" }).click();
    const dialog = other.getByRole("dialog", { name: `Resume ${ENDPOINT}` });
    await dialog
      .getByRole("textbox", { name: /^Justification/ })
      .fill("Checked with the SOC lead: no misuse; the endpoint connection runs again.");
    await dialog.getByRole("button", { name: "Resume" }).click();
    await expect(dialog).toHaveCount(0, { timeout: 30_000 });
    await expect(theirs).toContainText(`${ENDPOINT} is running.`);
  });
  await test.step("pfrei works as SOC L2 again", async () => {
    await deactivateRole(lead, "soc_lead");
  });
});

test("auditor1 reads the evidence of both versions 2, with no control to change them", async ({
  browser,
}) => {
  const page = await as(browser, "auditor1");
  const reader = client(page, "auditor1");
  const before = (await records(reader, "notebook.evidence_read")).filter(
    (r) => str(r["actorId"]) === "auditor1",
  ).length;
  for (const ref of [XDR_INTAKE, ISOLATE_ACT]) {
    await page.goto(notebookPage(ref));
    await expect(main(page).getByRole("heading", { level: 1 })).toHaveText(`${ref.stem}.ipynb`);
    for (const name of [
      "Promote to PROD…",
      "Deploy to TEST…",
      "Stop at once…",
      "Resume…",
      "Mark degraded…",
      "Approve as owner…",
      "Edit in the editor",
    ]) {
      await expect(main(page).getByRole("button", { name })).toHaveCount(0);
      await expect(main(page).getByRole("link", { name })).toHaveCount(0);
    }
    await page.goto(`${notebookPage(ref)}?view=evidence&version=2`);
    await expect(main(page).getByRole("heading", { level: 1 })).toHaveText(
      `Evidence of ${ref.stem}.ipynb version 2`,
    );
    const bundle = main(page).getByRole("region", { name: "Evidence of version 2" });
    await expect(bundle).toContainText("Reading this bundle is recorded in the audit trail.");
    await expect(bundle).toContainText(/Author\s*admin1/);
    await expect(bundle).toContainText(/Promoted by\s*admin2/);
    await expect(bundle.getByRole("region", { name: "Promotion checklist" })).toContainText(
      "Every check passed",
    );
    await expect(bundle.getByRole("button", { name: "Download as JSON" })).toBeVisible();
  }
  await expect
    .poll(
      async () =>
        (await records(reader, "notebook.evidence_read")).filter(
          (r) => str(r["actorId"]) === "auditor1",
        ).length,
      { message: "both reads are in the audit trail" },
    )
    .toBeGreaterThanOrEqual(before + 2);
});

test("admin1 opens a draft of Detection on the edit page and discards it", async ({ browser }) => {
  test.setTimeout(5 * MINUTE);
  const page = await as(browser, "admin1");
  await page.goto(`${NB}/silver-defender-xdr/edit`);
  await expect(main(page).getByRole("heading", { level: 1 })).toHaveText(
    "Edit silver-defender-xdr.ipynb",
  );
  const open = main(page).getByRole("button", { name: "Open a draft" });
  const discard = main(page).getByRole("button", { name: "Discard draft…" });
  await expect(open.or(discard).first()).toBeVisible({ timeout: 20_000 });
  if ((await discard.count()) === 0) await open.click();
  await expect(discard).toBeVisible({ timeout: 60_000 });
  await expect(main(page)).toContainText(/draft\/admin1\/detection-/);
  await discard.click();
  const dialog = page.getByRole("dialog", { name: /^Discard your draft draft\/admin1\// });
  await dialog.getByRole("button", { name: "Discard draft" }).click();
  await expect(dialog).toHaveCount(0, { timeout: 30_000 });
  await expect(main(page)).toContainText(/was discarded/);
});

test("every old Sources, Flows and Connectors URL redirects to its new page", async ({
  browser,
}) => {
  const page = await as(browser, "admin2");
  /**
   * The connector definition's own version (v1, the baseline the notebook continues): a
   * version 2 of defender-xdr was never a connector version on this world (NB-060).
   */
  const connectorBaseline: [string, string] = [
    "/admin/connectors/defender-xdr/versions/1?against=prod",
    `${NB}/bronze-defender-xdr?view=version&version=1&against=prod&connector=defender-xdr`,
  ];
  const cases: [string, string][] = [
    ["/admin/sources", "/admin/capabilities"],
    ["/admin/flows", "/admin/capabilities"],
    ["/admin/connectors", "/admin/capabilities"],
    ["/admin/flows/defender-xdr", `${NB}/silver-defender-xdr?flow=defender-xdr`],
    [
      "/admin/flows/defender-xdr/versions/1",
      `${NB}/silver-defender-xdr?view=version&version=1&flow=defender-xdr`,
    ],
    [
      "/admin/flows/defender-xdr/diff?from=1&to=2",
      `${NB}/silver-defender-xdr?view=diff&from=1&to=2&flow=defender-xdr`,
    ],
    ["/admin/connectors/defender-xdr", `${NB}/bronze-defender-xdr?connector=defender-xdr`],
    connectorBaseline,
    [
      "/admin/connectors/defender-xdr/versions/1/evidence",
      `${NB}/bronze-defender-xdr?view=evidence&version=1&connector=defender-xdr`,
    ],
    [
      "/admin/connectors/defender-endpoint/actions/endpoint.isolate",
      `${NB}/act-defender-endpoint-endpoint-isolate?view=action&connector=defender-endpoint&action=endpoint.isolate`,
    ],
  ];
  for (const [from, to] of cases) {
    await page.goto(from);
    await expect(page, from).toHaveURL((url) => `${url.pathname}${url.search}` === to, {
      timeout: 20_000,
    });
    await expect(main(page).getByRole("heading", { level: 1 }), from).toBeVisible();
    await expect(main(page).getByRole("heading", { level: 1 }), from).not.toHaveText(/not found/i);
  }
});

test("every notebook.*, source.* and capability.* step of this spec and the reset is in the audit trail", async ({
  browser,
}) => {
  const reader = client(await as(browser, "auditor1"), "auditor1");
  const verify = uvRun(["vs-audit", "verify"]);
  expect(verify.status, `${verify.stdout.slice(-1000)}\n${verify.stderr.slice(-1000)}`).toBe(0);
  /**
   * The events the live reset and this spec make (vibesoar_contracts.notebooks.AUDIT_EVENTS
   * and the worker's notebook.canaries_run), so the check holds whatever ran before it. The
   * reset (scripts/demo_capabilities.py) makes the baseline, admin1's equivalence requests
   * and admin2's capability switches; this spec makes the rest, or 08-connectors did the
   * same steps first and this spec read them (sections 2 and 3).
   *
   * Checked elsewhere, by the spec that makes them (BD-014): notebook.degraded and
   * notebook.rolled_back come only from 08-connectors' v3 that breaks the canary; its
   * step 4 asserts the canary's degradation record and its audit test both events.
   * Not made by a demo run: notebook.upgrade_proposed (a KNOTS release over PROD connector
   * versions), notebook.draft_submitted (it would move the content branch),
   * notebook.assistant_session_* (Claude in the editor, no egress).
   */
  const expected: [string, (r: JsonObject) => boolean][] = [
    ["notebook.baseline_activated", () => true],
    ["notebook.versions_synced", (r) => str(r["actorId"]) === "admin1"],
    ["notebook.deployed_to_test", (r) => str(r["actorId"]) === "admin1"],
    ["notebook.owner_approved", (r) => str(r["actorId"]) === "sbrunner"],
    ["notebook.promoted_to_prod", (r) => str(r["actorId"]) === "admin2"],
    ["notebook.canaries_run", () => true],
    ["notebook.evidence_read", (r) => str(r["actorId"]) === "auditor1"],
    ["notebook.draft_opened", (r) => str(r["actorId"]) === "admin1"],
    ["notebook.draft_discarded", (r) => str(r["actorId"]) === "admin1"],
    ["source.stopped", (r) => str(r["actorId"]) === "pfrei"],
    ["source.resumed", (r) => str(r["actorId"]) === "admin1"],
    ["capability.equivalence_requested", (r) => str(r["actorId"]) === "admin1"],
    ["capability.switched", (r) => str(r["actorId"]) === "admin2"],
  ];
  await expect
    .poll(
      async () => {
        const missing: string[] = [];
        for (const [action, matches] of expected) {
          if (!(await records(reader, action)).some(matches)) missing.push(action);
        }
        return missing;
      },
      { message: "steps of this spec and the reset without an audit record", timeout: 60_000 },
    )
    .toEqual([]);
  await test.step("each step names ids, hashes and its justification, never a payload or a secret", async () => {
    for (const action of ["notebook.promoted_to_prod", "source.stopped", "capability.switched"]) {
      for (const record of (await records(reader, action)).slice(0, 20)) {
        const text = JSON.stringify(record);
        expect(text, action).not.toContain("KNOTS e2e read shadow probe");
        expect(text, action).not.toMatch(/api-token\/|Bearer /);
      }
    }
  });
  await test.step("every version of the demo changes is still the notebook's own: v2 in PROD", async () => {
    for (const ref of [XDR_INTAKE, ISOLATE_ACT]) {
      const all = await versions(reader, ref);
      expect(all.find((v) => num(v["version"]) === 2)?.["status"], `${ref.stem} v2`).toBe(
        "in_prod",
      );
    }
  });
  await test.step("a version card of each in PROD shows who promoted it", async () => {
    const page = await as(browser, "auditor1");
    await page.goto(notebookPage(XDR_INTAKE));
    await expect(versionCard(page, "PROD v2")).toContainText(/Promoted by\s*admin2/);
  });
});

import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";

import { expect, test, type Browser, type Page } from "@playwright/test";

import { signIn } from "../operators/session";
import { answerKeycloak } from "../src/auth";
import { REPO_ROOT, uvRun } from "../src/cli";
import {
  BASE,
  DOMAIN,
  OWNER_NOTE_C14,
  PROMOTION_C14,
  api,
  approveAsOwner,
  check,
  detailOf,
  domain,
  explanation,
  gateOf,
  holdsC14,
  hrEnvelope,
  impactOf,
  loadedEverywhere,
  main,
  openVersion,
  promote,
  recompute,
  status,
  untilShadowCompleted,
  versionOf,
  versions,
  who,
} from "../src/config";
import { pushContent } from "../src/content";
import { type Json, type JsonObject, list, num, obj, str } from "../src/notebooks";
import { isSignedIn, person, restoreRoles, saveSession, type Person } from "../src/people";
import { activateRole, deactivateRole } from "../src/roles";
import type { DemoUser } from "../src/users";
import { changesWorld } from "../src/world";

changesWorld(
  "rbac C14 in PROD (v2, or the later version that holds it): pfrei reads uebaHr",
  "rbac without GP-009 (v3 after a fresh reset) degraded and retired, PROD back on the version before it",
);

/**
 * One window per person, signed in again when the session ended: the spec waits up to an
 * hour for the shadow evaluation, longer than the 15 minutes of idle time a session has
 * (NFR-03), so a person who waited signs in again, as they would.
 */
const sessions = new Map<DemoUser, Person>();
let sbrunnerPage: Page | undefined;

/** FT-003: pfrei's SOC lead ends here even when a step failed before her deactivation. */
async function restoreRolesEvenAfterAFailedStep(known: Person): Promise<void> {
  await restoreRoles(known.context, known.user).catch(() => undefined);
}

test.afterAll(async () => {
  await sbrunnerPage?.context().close();
  for (const known of sessions.values()) {
    await restoreRolesEvenAfterAFailedStep(known);
    await known.context.close();
  }
});

async function personOf(browser: Browser, user: DemoUser): Promise<Person> {
  const known = sessions.get(user);
  if (known !== undefined && (await isSignedIn(known.context, user))) return known;
  await known?.context.close();
  const fresh = await person(browser, user);
  sessions.set(user, fresh);
  return fresh;
}

const MINUTE = 60_000;
/** Rule #88's request (provenance of SEC-INC-48213) and an unrelated firewall request. */
const RULE_REQUEST = "FW-REQ-31402";
const UNRELATED_REQUEST = "FW-REQ-47950";

/**
 * Access rules as versioned content (CF-040, ADR 0017), in the web app, each step with the
 * person's own session. docs/demo-script.md, add-on E.
 *
 *  1. GP-009, the user's own rule, is one line with its reason in `roles.yaml`; the demo
 *     change v2 (C14, `needToKnow.hr.grantedToTeams: [insider-risk]`) waits in TEST: admin1
 *     committed and deployed it with a justification in the live reset
 *     (`scripts/demo_config.py`, as CF-023 and the reset drive it), and the impact report
 *     names Insider Risk's people, pfrei and esutter (AN-047), as the ones who gain.
 *  2. admin1 cannot promote his own version (four-eyes), in the UI and in the API.
 *  3. The shadow evaluation of v2 against PROD completes (`VIBESOAR_CONFIG_SHADOW_MIN_*`
 *     of the stack; the isolated e2e stack runs the shortest the settings allow, 1 h and
 *     1 decision; 24 h and 1000 in every other deployment).
 *  4. sbrunner (CISO office) approves v2 as the owner team, admin2 promotes it, every
 *     process loads it, and pfrei then reads the HR context `uebaHr` of jmeier unmasked.
 *  5. A version that removes GP-009: admin1 commits, syncs and deploys it (the access cases
 *     of GP-009 change their expectation, so the owner team approves it too); admin2
 *     promotes it as an emergency narrowing; A. Vogel (SOC L1) loses the firewall read;
 *     pfrei (SOC lead) marks it degraded; admin1 rolls back in one click; A. Vogel reads
 *     the firewall requests again.
 *  6. The evidence bundle as auditor1; every config event of the trail names its
 *     `policyVersion`; `vs-audit verify` is OK.
 *
 * The version numbers are the fresh reset's: v1 in PROD, v2 (C14) in TEST, v3 the version
 * without GP-009. AN-042: when a spec before this file (20 through `ensureC14InProd`, 22 or
 * 23 through the analyst rules) promoted C14 or a later version that still holds it, every
 * step finds its version by content instead (`holdsC14` over the compiled value): C14 is
 * the first version that holds it, the version without GP-009 is the next one registered,
 * and the rollback returns to the version it replaced in PROD.
 *
 * Needs the live reset (docs/runbook.md 2.1) with the stack's flows repository in
 * VIBESOAR_FLOWS_REPOSITORY (default var/flows-repo, the checkout compose mounts). Changes
 * the world for good, like the rest of the suite: run it on a fresh reset.
 */
const GP_009_LINE = "      firewall_request: global # GP-009, decision of the user 2026-11-01";
const GP_009_BLOCK =
  "    readByTicketType: # widens ticket.read (and so ticket.watch) for these types only\n" +
  `${GP_009_LINE}\n` +
  "      firewall_change: global\n" +
  "      rule_recertification: global\n";
/** The cases of GP-009 whose expectation changes without it (packages/db/tests). */
const GP_009_CASES = [
  "l1-reads-any-fw-request",
  "l1-watches-fw-request",
  "l1-reads-any-fw-change",
  "l1-reads-any-rule-recertification",
  "l2-reads-confidential-with-clearance",
];
const WITHOUT_GP_009 =
  "config/rbac: withdraw GP-009 (the SOC reads firewall tickets only through provenance)";

const OWNER_NOTE_V2 = OWNER_NOTE_C14;
const PROMOTION_V2 = PROMOTION_C14;
const DEPLOY_V3 =
  "GP-009 withdrawn on request of the CISO office: the SOC reads firewall tickets only through provenance again (CF-040 e2e).";
const OWNER_NOTE_V3 = "CISO office: the GP-009 cases follow the withdrawal; nobody gains.";
const PROMOTION_V3 =
  "Emergency narrowing: GP-009 withdrawn at once, losses only, reviewed with the impact report (CF-040 e2e).";
const DEGRADED_V3 = "SOC L1 lost the firewall trail it needs to triage rule #88 (CF-040 e2e).";
const ROLLBACK_V3 = "Back to v2: GP-009 stays until the SOC has another way to the firewall trail.";

const page = async (browser: Browser, user: DemoUser) => (await personOf(browser, user)).page;
const admin1 = (browser: Browser) => page(browser, "admin1");
const admin2 = (browser: Browser) => page(browser, "admin2");
const auditor = (browser: Browser) => page(browser, "auditor1");
const avogel = (browser: Browser) => page(browser, "avogel");
const pfrei = (browser: Browser) => page(browser, "pfrei");
/** AN-047: the cid-cleared investigator of Insider Risk, so C14 names her too. */
const esutter = (browser: Browser) => page(browser, "esutter");

/** sbrunner (CISO office) is not one of the suite's demo users: the operators' sign-in. */
async function sbrunner(browser: Browser): Promise<Page> {
  if (sbrunnerPage !== undefined) {
    const me = await sbrunnerPage.request.get("/api/v1/me");
    const body = me.ok() ? ((await me.json()) as { user?: { id?: string } }) : {};
    if (body.user?.id === "sbrunner") return sbrunnerPage;
    await sbrunnerPage.context().close();
  }
  const context = await signIn(browser, "sbrunner");
  sbrunnerPage = await context.newPage();
  return sbrunnerPage;
}

/** pfrei with the SOC lead role switched on (LV-041: a step-up). */
async function pfreiAsLead(browser: Browser): Promise<Page> {
  const lead = await personOf(browser, "pfrei");
  const steppedUp = await activateRole(lead.page, "soc_lead", {
    justification: "CF-040 e2e: marks an access configuration version degraded as SOC lead",
    reauthenticate: (p) => answerKeycloak(p, "pfrei"),
  });
  if (steppedUp) await saveSession(lead.context, "pfrei");
  return lead.page;
}

const FLOWS_REPO = ((path: string) => (isAbsolute(path) ? path : resolve(REPO_ROOT, path)))(
  process.env["VIBESOAR_FLOWS_REPOSITORY"] ?? "var/flows-repo",
);

function git(...args: string[]): string {
  const done = spawnSync("git", ["-C", FLOWS_REPO, "-c", "core.hooksPath=/dev/null", ...args], {
    encoding: "utf8",
    timeout: 60_000,
    env: {
      ...process.env,
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_AUTHOR_NAME: "Platform Admin",
      GIT_AUTHOR_EMAIL: "admin1@privatbank.example",
      GIT_COMMITTER_NAME: "Platform Admin",
      GIT_COMMITTER_EMAIL: "admin1@privatbank.example",
    },
  });
  if (done.status !== 0) throw new Error(`git ${args[0] ?? ""} failed: ${done.stderr.trim()}`);
  return done.stdout.trim();
}

/**
 * The case blocks of `ids` changed to the denial they get without GP-009, no longer
 * pinned (a pinned case of the current suite guards the rollback to the version before).
 */
function withdrawCases(text: string): string {
  const blocks = text.split(/(?=^ {2}- id: )/m);
  return blocks
    .map((block) => {
      const id = /^ {2}- id: (\S+)/.exec(block)?.[1];
      if (id === undefined || !GP_009_CASES.includes(id)) return block;
      const changed = block
        .replace("    expect: allow\n", "    expect: deny\n    reason: out_of_scope\n")
        .replace("    pinned: true\n", "")
        .replace(
          / {4}why: .*\n/,
          "    why: GP-009 withdrawn; the SOC reads it only through provenance\n",
        );
      if (changed === block) throw new Error(`case ${id} has another shape`);
      return changed;
    })
    .join("");
}

/**
 * admin1's commit without GP-009, on top of v2 (once; the commit SHA), fetched into the
 * stack's content repository (NB-076, NB-060: the API reads its own volume, never the
 * host's checkout; without the push the sync registers nothing).
 */
function commitWithoutGp009(): string {
  const known = git("log", "-1", "--format=%H", `--grep=${WITHOUT_GP_009}`, "--fixed-strings");
  if (known !== "") {
    pushContent();
    return known;
  }
  const roles = resolve(FLOWS_REPO, "config/rbac/roles.yaml");
  const suite = resolve(FLOWS_REPO, "config/rbac/tests/soc-firewall-read.yaml");
  const text = readFileSync(roles, "utf8");
  if (!text.includes(GP_009_BLOCK)) throw new Error("roles.yaml has no GP-009 block to remove");
  writeFileSync(roles, text.replace(GP_009_BLOCK, ""));
  writeFileSync(suite, withdrawCases(readFileSync(suite, "utf8")));
  git("add", "--", "config/rbac");
  git("commit", "-q", "-m", WITHOUT_GP_009);
  const sha = git("rev-parse", "HEAD");
  pushContent();
  return sha;
}

/**
 * The RBAC domain's window of the overview (FT-093): every domain has its own card with
 * its own "Sync from the repository", so a step on RBAC is scoped to its card.
 */
function rbacCard(page: Page) {
  return main(page).getByRole("region", { name: "Access rules (RBAC)", exact: true });
}

/**
 * FT-093: every domain is loaded since FT-040, and the loader of a domain other than RBAC
 * names the version it loaded (`sla:1`) in its own `config.loaded` and `config.load_refused`
 * records (the loaders' shared core). Exactly that label is accepted for exactly those
 * records; every other record names the RBAC version in force, as before.
 */
function ownLoad(action: string, payload: JsonObject): string | undefined {
  const domain = str(payload["domain"]);
  if (!["config.loaded", "config.load_refused"].includes(action) || domain === "rbac") {
    return undefined;
  }
  const version = num(payload["version"]);
  return domain !== "" && version >= 1 ? `${domain}:${String(version)}` : undefined;
}

async function versionByCommit(page: Page, sha: string): Promise<number> {
  const found = (await versions(page)).find((v) => str(v["commitSha"]) === sha);
  return num(found?.["version"]);
}

/** The version PROD ran before `n`: the `fromVersion` of `n`'s promotion (its evidence). */
async function promotedFrom(page: Page, n: number): Promise<number> {
  const evidence = obj(await api(page, `/config/${DOMAIN}/versions/${String(n)}/evidence`));
  const promotion = list(evidence["activations"])
    .map(obj)
    .find((a) => str(a["kind"]) === "promote" && num(a["version"]) === n);
  const from = num(promotion?.["fromVersion"]);
  expect(from, `v${String(n)} was promoted over a version in PROD`).toBeGreaterThan(0);
  return from;
}

/** The version without GP-009 (step 5), by its commit: v3 after a fresh reset. */
async function withdrawal(page: Page): Promise<number> {
  const sha = git("log", "-1", "--format=%H", `--grep=${WITHOUT_GP_009}`, "--fixed-strings");
  const n = sha === "" ? 0 : await versionByCommit(page, sha);
  expect(n, "the version without GP-009 is registered (step 5)").toBeGreaterThan(0);
  return n;
}

/**
 * FT-003: C14 may run in PROD before this file starts, when a spec that needs it ran first
 * and called `ensureC14InProd` (src/config.ts, the same dialogs, people and notes as steps
 * 3 and 4 here), or put a later version into PROD that still holds it (AN-042: the analyst
 * rules of 22 and 23, rbac v3). Steps 1 to 4 then check what that promotion left instead
 * of making it again; on a fresh reset, and in the full suite in name order, they make
 * every step. By content, never by number: `C14_BEFORE` when PROD's compiled value holds
 * C14, `C14_VERSION` the first version that holds it (v2 of the reset), `PROD_AT_START`
 * the version PROD ran when this file started.
 */
let C14_BEFORE = false;
let C14_VERSION = 0;
let PROD_AT_START = 0;
test.beforeAll(async ({ browser }) => {
  const page = await admin1(browser);
  PROD_AT_START = num(obj((await domain(page))["prod"])["version"]);
  C14_BEFORE = holdsC14((await detailOf(page, PROD_AT_START))["compiled"]);
  const numbers = (await versions(page)).map((v) => num(v["version"])).sort((a, b) => a - b);
  C14_VERSION = 0;
  for (const n of numbers) {
    if (holdsC14((await detailOf(page, n))["compiled"])) {
      C14_VERSION = n;
      break;
    }
  }
});

/** The version that holds C14 and runs in PROD after step 4: C14 itself on a fresh reset. */
function c14InProd(): number {
  return C14_BEFORE ? PROD_AT_START : C14_VERSION;
}

test("GP-009 is one line with its reason; v2 waits in TEST, deployed by admin1 with a justification", async ({
  browser,
}) => {
  const { page, lead } =
    await test.step("everybody of this file signs in now, so the impact report computed before the owner approval already knows their groups (the directory facts come with a sign-in)", async () => {
      const admin = await admin1(browser);
      const insiderRiskLead = await pfrei(browser);
      await esutter(browser);
      await admin2(browser);
      await avogel(browser);
      await auditor(browser);
      await sbrunner(browser);
      return { page: admin, lead: insiderRiskLead };
    });

  await page.goto(BASE);
  await expect(main(page).getByRole("heading", { level: 1 })).toHaveText("Access configuration");
  expect(C14_VERSION, "a version holds the demo change C14").toBeGreaterThan(0);
  const found = await domain(page);
  const prod = num(obj(found["prod"])["version"]);
  if (C14_BEFORE) {
    expect(
      holdsC14((await detailOf(page, prod))["compiled"]),
      `C14, promoted before this file: PROD v${String(prod)} holds it`,
    ).toBe(true);
    expect(prod, "PROD runs C14 or a later version").toBeGreaterThanOrEqual(C14_VERSION);
    expect(str((await versionOf(page, prod))["status"])).toBe("in_prod");
  } else {
    expect(prod, "PROD runs version 1 after the reset").toBe(1);
    expect(num(obj(found["test"])["version"]), "the demo change C14 is in TEST").toBe(C14_VERSION);
  }

  await openVersion(page, C14_VERSION);
  const v2 = await versionOf(page, C14_VERSION);
  /** A later version in PROD retired C14's own version (it replaced it in PROD). */
  const c14Status = C14_VERSION === PROD_AT_START ? "in_prod" : "retired";
  expect(str(v2["status"])).toBe(C14_BEFORE ? c14Status : "in_test");
  expect(str(v2["authorId"])).toBe("admin1");
  expect(str(v2["deployedBy"])).toBe("admin1");
  expect(str(v2["justification"])).toContain("Insider Risk needs the HR context");
  await expect(main(page).getByText(str(v2["justification"])).first()).toBeVisible();

  await test.step("the user's own rule is one line, with its reason next to it", async () => {
    const roles = main(page).locator("details").filter({ hasText: "config/rbac/roles.yaml" });
    await roles.locator("summary").click();
    await expect(roles.locator("pre")).toContainText(GP_009_LINE.trim());
  });

  await test.step("here is who it affects: Insider Risk's people (pfrei, esutter) gain need-to-know:hr, nobody loses", async () => {
    await test.step("the reset computed the report before anybody signed in (the directory facts come with a sign-in), so a platform admin computes it again now; once C14 runs in PROD, the page shows the report its promotion reviewed", async () => {
      if (C14_BEFORE) await page.goto(`${BASE}/${DOMAIN}/versions/${String(C14_VERSION)}/impact`);
      else await recompute(page, C14_VERSION);
    });
    const gainers = main(page).getByRole("table", { name: /gains?$/ });
    await expect(gainers).toContainText("pfrei");
    const impact = await impactOf(page, C14_VERSION);
    expect([...who(impact, "gained")].sort()).toEqual(["esutter", "pfrei"]);
    expect(who(impact, "lost").size).toBe(0);
  });

  await test.step("before the change, pfrei's HR read stays masked (G13), whatever her clearance", async () => {
    if (!C14_BEFORE) expect((await hrEnvelope(lead))["masked"]).toBe(true);
  });
});

test("admin1 cannot promote his own version", async ({ browser }) => {
  const page = await admin1(browser);
  if (C14_BEFORE) {
    /** Promoted before this file: by another platform admin than its author. */
    const v2 = await versionOf(page, C14_VERSION);
    expect(str(v2["authorId"])).toBe("admin1");
    expect(str(v2["promotedBy"])).toBe("admin2");
    return;
  }
  await openVersion(page, C14_VERSION);
  const button = main(page).getByRole("button", { name: "Promote to PROD", exact: true });
  await expect(button).toBeDisabled();
  await expect
    .poll(() => explanation(page, "Promote to PROD"))
    .toContain("You wrote this version. Another platform admin promotes it.");

  await test.step("the API refuses it too, whatever the browser shows", async () => {
    const v2 = await versionOf(page, C14_VERSION);
    const impact = await impactOf(page, C14_VERSION);
    const promoteUrl = `/api/v1/config/${DOMAIN}/versions/${String(C14_VERSION)}/promote-prod`;
    const response = await page.request.post(promoteUrl, {
      data: {
        commitSha: str(v2["commitSha"]),
        compiledSha256: str(v2["compiledSha256"]),
        impactSha256: str(impact["reportSha256"]),
        reviewedShadowEvaluationIds: [],
        justification: "admin1 tries to promote his own version (CF-040 e2e, must be refused).",
        restorePrevious: "allowed",
        emergency: false,
        note: "must be refused",
      },
    });
    expect(response.status(), await response.text()).toBe(403);
    const body = obj((await response.json()) as Json);
    const reasons = [str(obj(body["details"])["reason"]), JSON.stringify(body["details"] ?? {})];
    expect(reasons.join(" ")).toContain("own_commit");
    expect(str((await versionOf(page, C14_VERSION))["status"])).toBe("in_test");
  });
});

test("the shadow evaluation of v2 completes against PROD", async ({ browser }) => {
  test.setTimeout(80 * MINUTE);
  const page = await admin2(browser);
  const gate = await gateOf(page, C14_VERSION);
  const minHours = num(gate["shadowMinHours"]);
  expect(minHours, "the e2e stack runs the shortest shadow evaluation (1 h)").toBeLessThanOrEqual(
    1,
  );
  /**
   * Against the version PROD ran before C14 (v1 after the reset; once C14 was promoted,
   * the version its promotion replaced).
   */
  const against = C14_BEFORE ? await promotedFrom(page, C14_VERSION) : PROD_AT_START;
  await untilShadowCompleted(page, C14_VERSION, against);
  await openVersion(page, C14_VERSION);
  await expect(
    main(page)
      .getByText(`Against PROD v${String(against)}, completed`)
      .first(),
  ).toBeVisible();
});

test("sbrunner approves v2 as the owner team, admin2 promotes it, pfrei reads uebaHr unmasked", async ({
  browser,
}) => {
  test.setTimeout(10 * MINUTE);
  const { owner, promoter, lead } =
    await test.step("whoever's session ended during the wait signs in again before the report is computed again, so the report is newer than every directory sync", async () => {
      const cisoOffice = await sbrunner(browser);
      const admin = await admin2(browser);
      const insiderRiskLead = await pfrei(browser);
      await esutter(browser);
      await auditor(browser);
      await avogel(browser);
      return { owner: cisoOffice, promoter: admin, lead: insiderRiskLead };
    });

  if (C14_BEFORE) {
    /** Promoted before this file through the same steps (ensureC14InProd). */
    const ownerApprovalOfTheEarlierPromotion = check(
      await gateOf(promoter, C14_VERSION),
      "owner_approval",
    );
    expect(ownerApprovalOfTheEarlierPromotion["passed"]).toBe(true);
  } else {
    await test.step("the impact report must be newer than the last directory sync (sign-ins and token refreshes during the shadow evaluation's hour)", async () => {
      await recompute(promoter, C14_VERSION);
      expect([...who(await impactOf(promoter, C14_VERSION), "gained")].sort()).toEqual([
        "esutter",
        "pfrei",
      ]);
    });

    await approveAsOwner(owner, C14_VERSION, OWNER_NOTE_V2);
    await expect
      .poll(async () => check(await gateOf(promoter, C14_VERSION), "owner_approval")["passed"])
      .toBe(true);

    await promote(promoter, C14_VERSION, PROMOTION_V2, { emergency: false });
  }
  /** PROD runs a version that holds C14: C14 itself, or the later version found at the start. */
  const prod = c14InProd();
  expect(holdsC14((await detailOf(promoter, prod))["compiled"]), `v${String(prod)} holds C14`).toBe(
    true,
  );
  expect(str((await versionOf(promoter, prod))["status"])).toBe("in_prod");
  expect(str((await versionOf(promoter, C14_VERSION))["promotedBy"])).toBe("admin2");
  await loadedEverywhere(promoter, prod);
  await promoter.goto(BASE);
  await expect(
    rbacCard(promoter)
      .getByText(/Loaded by \d+ of \d+ process/)
      .first(),
  ).toBeVisible();

  await test.step("the first real change: Insider Risk reads the HR context it needs, nobody else does", async () => {
    await expect
      .poll(async () => (await hrEnvelope(lead))["masked"] ?? false, {
        message: "pfrei reads jmeier's uebaHr unmasked",
        timeout: MINUTE,
      })
      .toBe(false);
    const envelope = await hrEnvelope(lead);
    expect(str(envelope["needToKnow"])).toBe("hr");
    expect(list(envelope["factors"]).length).toBeGreaterThan(0);
    /** The unmasked read is a sensitive read: one audit record, attribute and topic only. */
    const audit = await auditor(browser);
    await expect
      .poll(
        async () =>
          list(await api(audit, "/audit/records?action=entity.read&actorId=pfrei&limit=50"))
            .map(obj)
            .map((r) => obj(obj(r["details"])["payload"]))
            .some((p) => str(p["attribute"]) === "uebaHr" && str(p["needToKnow"]) === "hr"),
        { message: "pfrei's read of uebaHr is in the audit trail", timeout: MINUTE },
      )
      .toBe(true);
    expect((await hrEnvelope(await auditor(browser)))["masked"], "never for auditors (G13)").toBe(
      true,
    );
    expect((await hrEnvelope(await avogel(browser)))["masked"], "not for SOC L1").toBe(true);
  });
});

test("a version without GP-009: admin1 commits, syncs and deploys it to TEST", async ({
  browser,
}) => {
  const page = await admin1(browser);
  const analyst = await avogel(browser);
  expect(await status(analyst, `/tickets/${RULE_REQUEST}`), "GP-009: A. Vogel reads it").toBe(200);
  expect(await status(analyst, `/tickets/${UNRELATED_REQUEST}`)).toBe(200);

  const latest = Math.max(0, ...(await versions(page)).map((v) => num(v["version"])));
  const sha = commitWithoutGp009();
  await page.goto(BASE);
  const known = await versionByCommit(page, sha);
  if (known === 0) {
    await rbacCard(page).getByRole("button", { name: "Sync from the repository" }).click();
    await expect(rbacCard(page).getByText("1 new version registered.")).toBeVisible({
      timeout: 60_000,
    });
  }
  /** The next version number (v3 after a fresh reset), above the version in PROD. */
  const n = await versionByCommit(page, sha);
  expect(n, "the commit is a version").toBe(known === 0 ? latest + 1 : known);
  expect(n, "after the version that holds C14 in PROD").toBeGreaterThan(c14InProd());
  await expect.poll(async () => str((await versionOf(page, n))["status"])).toBe("validated");

  await openVersion(page, n);
  await main(page).getByRole("button", { name: "Deploy to TEST", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: `Deploy version ${String(n)} to TEST` });
  await dialog.getByRole("textbox", { name: "Justification" }).fill(DEPLOY_V3);
  await dialog.getByRole("button", { name: "Deploy to TEST" }).click();
  await expect(dialog).toHaveCount(0, { timeout: 30_000 });
  const v3 = await versionOf(page, n);
  expect(str(v3["status"])).toBe("in_test");
  expect(str(v3["deployedBy"])).toBe("admin1");
  expect(v3["wider"]).toBe(false);
  expect(v3["narrower"]).toBe(true);

  await test.step("who it affects: every SOC analyst loses the wider firewall read, nobody gains", async () => {
    const impact = await impactOf(page, n);
    expect(who(impact, "gained").size).toBe(0);
    expect(who(impact, "lost")).toContain("avogel");
    const gate = await gateOf(page, n);
    expect(list(check(gate, "access_suite")["caseIdsChanged"]).map(str).sort()).toEqual(
      [...GP_009_CASES].sort(),
    );
    expect(str(check(gate, "owner_approval")["refusal"])).toBe("owner_approval_missing");
  });
});

test("the owner team approves the changed cases; admin2 promotes v3 as an emergency narrowing", async ({
  browser,
}) => {
  test.setTimeout(10 * MINUTE);
  const owner = await sbrunner(browser);
  const promoter = await admin2(browser);
  const analyst = await avogel(browser);
  const n = await withdrawal(promoter);
  await approveAsOwner(owner, n, OWNER_NOTE_V3);
  await promote(promoter, n, PROMOTION_V3, { emergency: true });
  const v3 = await versionOf(promoter, n);
  expect(str(v3["status"])).toBe("in_prod");
  expect(v3["emergency"]).toBe(true);
  expect(str(v3["restorePrevious"])).toBe("allowed");
  await loadedEverywhere(promoter, n);

  await test.step("without GP-009 the unrelated firewall request is out of A. Vogel's scope (404, as for an item that does not exist)", async () => {
    await expect
      .poll(() => status(analyst, `/tickets/${UNRELATED_REQUEST}`), { timeout: MINUTE })
      .toBe(404);
    expect(await status(analyst, `/tickets/${RULE_REQUEST}`)).toBe(404);
  });
});

test("pfrei marks v3 degraded as SOC lead; admin1 rolls back in one click; A. Vogel reads FW-REQ-31402 again", async ({
  browser,
}) => {
  test.setTimeout(10 * MINUTE);
  const lead = await pfreiAsLead(browser);
  const n = await withdrawal(await admin1(browser));
  /** The version the withdrawal replaced in PROD: the one that holds C14 (v2 after a reset). */
  const back = await promotedFrom(await admin1(browser), n);
  expect(holdsC14((await detailOf(await admin1(browser), back))["compiled"])).toBe(true);
  await openVersion(lead, n);
  await main(lead).getByRole("button", { name: "Mark degraded", exact: true }).click();
  const degrade = lead.getByRole("dialog", { name: `Mark version ${String(n)} degraded` });
  await degrade.getByRole("textbox", { name: "Reason" }).fill(DEGRADED_V3);
  await degrade.getByRole("button", { name: "Mark degraded" }).click();
  await expect(degrade).toHaveCount(0, { timeout: 20_000 });

  const page = await admin1(browser);
  await expect.poll(async () => str((await versionOf(page, n))["status"])).toBe("degraded");
  const from = `v${String(n)}`;
  const to = `v${String(back)}`;
  await page.goto(BASE);
  await expect(
    rbacCard(page).getByText(`PROD ${from} is degraded. A rollback to ${to} is possible.`),
  ).toBeVisible();
  await openVersion(page, n);
  await main(page).getByRole("button", { name: "Roll back", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: `Roll back from ${from} to ${to}` });
  await dialog
    .getByRole("checkbox", { name: `I confirm the rollback from ${from} to ${to}.` })
    .check();
  await dialog.getByRole("textbox", { name: "Reason" }).fill(ROLLBACK_V3);
  await dialog.getByRole("button", { name: "Roll back" }).click();
  await expect(dialog).toHaveCount(0, { timeout: 30_000 });
  await loadedEverywhere(page, back);
  expect(str((await versionOf(page, back))["restoredBy"])).toBe("admin1");

  const analyst = await avogel(browser);
  await expect
    .poll(() => status(analyst, `/tickets/${RULE_REQUEST}`), { timeout: MINUTE })
    .toBe(200);
  expect(await status(analyst, `/tickets/${UNRELATED_REQUEST}`)).toBe(200);
  await analyst.goto(`/tickets/${RULE_REQUEST}`);
  await expect(main(analyst).getByRole("heading", { level: 1 })).toBeVisible();

  await deactivateRole(lead, "soc_lead");
});

test("the evidence bundle as auditor1", async ({ browser }) => {
  const page = await auditor(browser);
  const c14 = C14_VERSION;
  const n = await withdrawal(page);
  const back = await promotedFrom(page, n);
  const before = await promotedFrom(page, c14);
  /**
   * C14's own bundle; the rollback is in the bundle of the version it restored, which is
   * C14's after a fresh reset.
   */
  const bundleLines = [
    [c14, `Promotion: v${String(before)} → v${String(c14)} by admin2`],
    [back, `Rollback: v${String(n)} → v${String(back)} by admin1`],
  ] as const;
  for (const [version, line] of bundleLines) {
    await page.goto(`${BASE}/${DOMAIN}/versions/${String(version)}/evidence`);
    await expect(main(page).getByRole("heading", { level: 1 })).toHaveText(
      `Evidence bundle of version ${String(version)}`,
    );
    await expect(main(page).getByText("sbrunner").first()).toBeVisible();
    await expect(main(page).getByText(line).first()).toBeVisible();
    await expect(main(page).getByRole("link", { name: "Download JSON" })).toBeVisible();
  }

  const evidence = obj(await api(page, `/config/${DOMAIN}/versions/${String(c14)}/evidence`));
  expect(str(evidence["justification"])).toContain("Insider Risk needs the HR context");
  const approvals = list(evidence["approvals"]).map(obj);
  expect(approvals.map((a) => [str(a["approverId"]), str(a["decision"]), str(a["note"])])).toEqual([
    ["sbrunner", "approve", OWNER_NOTE_V2],
  ]);
  const kinds = (bundle: JsonObject) =>
    list(bundle["activations"])
      .map(obj)
      .map((a) => `${str(a["kind"])}:${String(num(a["version"]))}:${str(a["activatedBy"])}`);
  expect(kinds(evidence)).toEqual(expect.arrayContaining([`promote:${String(c14)}:admin2`]));
  const restored = obj(await api(page, `/config/${DOMAIN}/versions/${String(back)}/evidence`));
  expect(kinds(restored)).toEqual(expect.arrayContaining([`rollback:${String(back)}:admin1`]));
  expect(
    list(evidence["shadowEvaluations"])
      .map(obj)
      .some((s) => str(s["status"]) === "completed"),
  ).toBe(true);
  expect(obj(evidence["gate"])["allowed"]).toBe(true);
  /** Ids, hashes, counts and case ids only: no work item, no person's record. */
  const bundle = JSON.stringify(evidence);
  for (const value of ["SEC-INC-", "FW-REQ-", "LAPTOP-ZH", "203.0.113.", '"factors"', "jmeier"]) {
    expect(bundle, `the bundle holds no ${value}`).not.toContain(value);
  }
  const v3 = obj(await api(page, `/config/${DOMAIN}/versions/${String(n)}/evidence`));
  expect(obj(v3["version"])["emergency"]).toBe(true);
  expect(str(v3["justification"])).toBe(DEPLOY_V3);
  expect(
    list(v3["approvals"])
      .map(obj)
      .map((a) => str(a["approverId"])),
  ).toEqual(["sbrunner"]);

  await test.step("admins read the bundle too; nobody else", async () => {
    const c14Evidence = `/config/${DOMAIN}/versions/${String(c14)}/evidence`;
    expect(await status(await admin2(browser), c14Evidence)).toBe(200);
    expect(await status(await avogel(browser), c14Evidence)).toBe(403);
  });
});

test("every config event is in the audit trail with policyVersion; vs-audit verify OK", async ({
  browser,
}) => {
  test.setTimeout(5 * MINUTE);
  const page = await auditor(browser);
  const run = [
    "config.deployed_to_test",
    "config.impact_computed",
    "config.owner_approved",
    "config.promoted_to_prod",
    "config.loaded",
    "config.degraded",
    "config.rolled_back",
    "config.versions_synced",
  ];
  const every = [
    ...run,
    "config.baseline_activated",
    "config.validated",
    "config.access_tests_run",
    "config.load_refused",
    "config.upgrade_proposed",
    "config.break_glass",
    "config.change_proposed",
    "access.simulated",
  ];
  /** The audit writer appends every 2 s, so the rollback shows within the poll. */
  const rollbackRecords = async () => {
    const records = list(await api(page, "/audit/records?action=config.rolled_back&limit=10"));
    return records.length;
  };
  await expect
    .poll(rollbackRecords, { message: "the rollback is in the audit trail", timeout: MINUTE })
    .toBeGreaterThan(0);
  const missing: string[] = [];
  for (const action of every) {
    const records = list(await api(page, `/audit/records?action=${action}&limit=200`)).map(obj);
    if (run.includes(action)) {
      expect(records.length, `${action} is in the audit trail`).toBeGreaterThan(0);
    }
    for (const record of records) {
      const payload = obj(obj(record["details"])["payload"]);
      const version = str(payload["policyVersion"]);
      if (!/^(code|rbac:[1-9][0-9]*)$/.test(version) && version !== ownLoad(action, payload)) {
        missing.push(`${action} #${String(num(record["seq"]))}`);
      }
    }
  }
  expect(missing, "config records without policyVersion").toEqual([]);

  await test.step("each step names the rules that decided it and carries its own text: the promotion of v2 under v1, of v3 under v2, the degradation and the rollback under v3 (after a fresh reset; else C14 under the version before it, the withdrawal under the version it replaced, the degradation and the rollback under the withdrawal)", async () => {
    const n = await withdrawal(page);
    const back = await promotedFrom(page, n);
    const before = await promotedFrom(page, C14_VERSION);
    const payloads = async (action: string) =>
      list(await api(page, `/audit/records?action=${action}&limit=50`))
        .map(obj)
        .map((r) => obj(obj(r["details"])["payload"]));
    const steps = [
      ...(await payloads("config.promoted_to_prod")),
      ...(await payloads("config.degraded")),
      ...(await payloads("config.rolled_back")),
    ].map((p) => `${str(p["policyVersion"])} ${JSON.stringify(p)}`);
    for (const [version, text] of [
      [`rbac:${String(before)}`, PROMOTION_V2],
      [`rbac:${String(back)}`, PROMOTION_V3],
      [`rbac:${String(n)}`, DEGRADED_V3],
      [`rbac:${String(n)}`, ROLLBACK_V3],
    ] as const) {
      expect(
        steps.some((s) => s.startsWith(`${version} `) && s.includes(text)),
        `a ${version} record carries "${text.slice(0, 30)}…"`,
      ).toBe(true);
    }
  });

  const verify = uvRun(["vs-audit", "verify"]);
  expect(verify.status, verify.stderr || verify.stdout).toBe(0);
  expect(verify.stdout).toMatch(/^OK: /m);
});

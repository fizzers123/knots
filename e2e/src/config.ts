import { expect, type Page } from "@playwright/test";

import { API_URL } from "./env";
import { type Json, type JsonObject, list, num, obj, str } from "./notebooks";

/**
 * Access rules as versioned content (CF-040, ADR 0017) as the access configuration pages
 * call them, with a person's own session: the reads 13-config waits on and the dialogs it
 * steps through, and the demo change C14 in PROD as a fixture (FT-003, `ensureC14InProd`).
 */
export const DOMAIN = "rbac";
export const BASE = "/admin/access-config";
const MINUTE = 60_000;
/**
 * The API computes the impact report before it answers: for the analyst version (every
 * demo person against every rule) that took 13.5 s on slot 2 (AN-090), longer than the
 * default 10 s of a poll.
 */
const RECOMPUTE_TIMEOUT_MS = 2 * 60_000;
/** The user whose UEBA score carries HR signals (docs/demo-script.md, 2:00). */
export const HR_SUBJECT = "user:jmeier";
/** The demo change C14 is rbac version 2 (scripts/demo_config.py, deployed by admin1). */
export const C14 = 2;
/** The topic and the team C14 grants it to (`config/rbac/` demo change, ADR 0017). */
export const C14_TOPIC = "hr";
export const C14_TEAM = "insider-risk";
export const OWNER_NOTE_C14 =
  "CISO office: Insider Risk works HR cases; the impact report shows pfrei and esutter only.";
export const PROMOTION_C14 =
  "HR need-to-know for Insider Risk (C14): owner-approved by the CISO office, shadow evaluation reviewed.";

export function main(page: Page) {
  return page.getByRole("main");
}

/** A read with the person's own session, as the web app makes it. */
export async function api(page: Page, path: string): Promise<Json> {
  const response = await page.request.get(`/api/v1${path}`);
  expect(response.ok(), `GET ${path}: HTTP ${String(response.status())}`).toBe(true);
  return (await response.json()) as Json;
}

export async function status(page: Page, path: string): Promise<number> {
  return (await page.request.get(`/api/v1${path}`)).status();
}

export async function versions(page: Page): Promise<JsonObject[]> {
  return list(await api(page, `/config/${DOMAIN}/versions?limit=50`)).map(obj);
}

/** `getConfigVersion`: the version, its documents, its compiled value and checks. */
export async function detailOf(page: Page, n: number): Promise<JsonObject> {
  return obj(await api(page, `/config/${DOMAIN}/versions/${String(n)}`));
}

export async function versionOf(page: Page, n: number): Promise<JsonObject> {
  return obj((await detailOf(page, n))["version"]);
}

/**
 * Whether the compiled value of an rbac version (`compiled` of `getConfigVersion`, absent
 * until it compiled) holds the demo change C14: its need-to-know topic `hr` is granted to
 * Insider Risk and readable by at least one role. By content, not by number (AN-042):
 * version 1 does not hold it, version 2 is C14, a later version holds it only as long as
 * it keeps that grant. The same rule as `holds_c14` of `scripts/demo_config.py`, read from
 * the compiled value, so a comment in `attributes.yaml` does not change the answer.
 */
export function holdsC14(compiled: Json | undefined): boolean {
  const topic = obj(obj(obj(obj(compiled)["attributes"])["needToKnow"])[C14_TOPIC]);
  const teams = list(topic["grantedToTeams"]).map(str);
  const roles = list(topic["roles"]).map(str);
  return teams.includes(C14_TEAM) && roles.some((r) => r !== "");
}

export async function domain(page: Page): Promise<JsonObject> {
  const all = list(await api(page, "/config/domains")).map(obj);
  return all.find((d) => str(d["domain"]) === DOMAIN) ?? {};
}

export async function gateOf(page: Page, n: number): Promise<JsonObject> {
  return obj(await api(page, `/config/${DOMAIN}/versions/${String(n)}/promotion-gate`));
}

export function check(gate: JsonObject, name: string): JsonObject {
  return (
    list(gate["checks"])
      .map(obj)
      .find((c) => str(c["name"]) === name) ?? {}
  );
}

export async function impactOf(page: Page, n: number): Promise<JsonObject> {
  return obj(await api(page, `/config/${DOMAIN}/versions/${String(n)}/impact`));
}

/** The user ids with a permission gained or lost in an impact report. */
export function who(impact: JsonObject, key: "gained" | "lost"): Set<string> {
  return new Set(
    list(impact["people"])
      .map(obj)
      .filter((p) => list(p[key]).length > 0)
      .map((p) => str(p["userId"])),
  );
}

/** Version `n` runs in PROD and every API and worker process loaded it ("loaded by n of n"). */
export async function loadedEverywhere(page: Page, n: number): Promise<void> {
  await expect
    .poll(
      async () => {
        const found = await domain(page);
        return (
          num(obj(found["prod"])["version"]) === n &&
          num(found["processes"]) > 0 &&
          num(found["loadedBy"]) === num(found["processes"])
        );
      },
      { message: `every process loads v${String(n)}`, timeout: 2 * MINUTE },
    )
    .toBe(true);
}

export async function openVersion(page: Page, n: number): Promise<void> {
  await page.goto(`${BASE}/${DOMAIN}/versions/${String(n)}`);
  await expect(main(page).getByRole("heading", { level: 1 })).toHaveText(
    `Access rules (RBAC), version ${String(n)}`,
  );
}

/** The explanation the page gives next to a blocked step (aria-describedby). */
export async function explanation(page: Page, name: string): Promise<string> {
  const button = main(page).getByRole("button", { name, exact: true });
  const id = await button.getAttribute("aria-describedby");
  if (id === null) return "";
  return (await page.locator(`[id="${id}"]`).innerText()).trim();
}

/** The HR envelope of jmeier as `page`'s person reads it (the entity the web app loads). */
export async function hrEnvelope(page: Page): Promise<JsonObject> {
  const entity = obj(await api(page, `/entities/${encodeURIComponent(HR_SUBJECT)}`));
  return obj(obj(entity["attributes"])["uebaHr"]);
}

/** "Compute again" on the impact page, as a platform admin; the report is then current. */
export async function recompute(page: Page, n: number): Promise<void> {
  const before = str((await impactOf(page, n))["reportSha256"]);
  const computedBefore = str((await impactOf(page, n))["computedAt"]);
  await page.goto(`${BASE}/${DOMAIN}/versions/${String(n)}/impact`);
  await main(page).getByRole("button", { name: "Compute again" }).click();
  await expect
    .poll(async () => str((await impactOf(page, n))["computedAt"]), {
      message: `the impact report of v${String(n)} is computed again (was ${before.slice(0, 8)})`,
      timeout: RECOMPUTE_TIMEOUT_MS,
    })
    .not.toBe(computedBefore);
  await expect
    .poll(async () => str(check(await gateOf(page, n), "impact_reviewed")["refusal"]), {
      message: "the impact report is newer than the last directory sync",
    })
    .toBe("");
  await page.reload();
}

/** Approve as owner in the version page's dialog, as sbrunner. */
export async function approveAsOwner(page: Page, n: number, note: string): Promise<void> {
  await openVersion(page, n);
  const approve = main(page).getByRole("button", { name: "Approve as owner", exact: true });
  await expect(approve).toBeEnabled({ timeout: 20_000 });
  await approve.click();
  const dialog = page.getByRole("dialog", { name: `Owner approval of version ${String(n)}` });
  await dialog
    .getByRole("checkbox", { name: "I reviewed the diff and the impact report of this version." })
    .check();
  await dialog.getByRole("textbox", { name: "Note" }).fill(note);
  await dialog.getByRole("button", { name: "Approve as owner" }).click();
  await expect(dialog).toHaveCount(0, { timeout: 20_000 });
}

/** Promote in the version page's dialog, as the second platform admin. */
export async function promote(
  page: Page,
  n: number,
  justification: string,
  { emergency }: { emergency: boolean },
): Promise<void> {
  await openVersion(page, n);
  const button = main(page).getByRole("button", { name: "Promote to PROD", exact: true });
  await expect(button, await explanation(page, "Promote to PROD")).toBeEnabled({
    timeout: 20_000,
  });
  await button.click();
  const dialog = page.getByRole("dialog", { name: `Promote version ${String(n)} to PROD` });
  await dialog
    .getByRole("checkbox", { name: "I confirm the commit and the compiled hash shown above." })
    .check();
  await dialog
    .getByRole("checkbox", { name: "I reviewed the impact report with the hash shown above." })
    .check();
  if (emergency) {
    await dialog.getByRole("checkbox", { name: /^Emergency narrowing:/ }).check();
  } else {
    await dialog
      .getByRole("checkbox", { name: /^I reviewed the .*shadow evaluations? shown/ })
      .check();
  }
  await dialog.getByRole("radio", { name: "Allowed" }).check();
  await dialog.getByRole("textbox", { name: "Justification" }).fill(justification);
  await dialog
    .getByRole("textbox", { name: "Note" })
    .fill("Reviewed in the version page (CF-040 e2e).");
  const submit = dialog.getByRole("button", { name: "Promote to PROD" });
  await expect(submit).toBeEnabled();
  await submit.click();
  await expect(dialog).toHaveCount(0, { timeout: 30_000 });
}

/** Whether a shadow evaluation of version `n` against PROD `prod` completed. */
export async function shadowCompleted(page: Page, n: number, prod: number): Promise<boolean> {
  const windows = list(
    await api(page, `/config/${DOMAIN}/versions/${String(n)}/shadow-evaluation`),
  );
  return windows
    .map(obj)
    .some((w) => str(w["status"]) === "completed" && num(w["prodVersion"]) === prod);
}

/**
 * Decisions for the shadow evaluation to count: it sees what `authorize()` decides
 * (mutations and the guarded reads), so the admin reads the canary overview.
 */
async function decideForTheShadowToCount(page: Page): Promise<void> {
  await page.request.get("/api/v1/canary/overview");
}

/** Waits for the shadow evaluation of `n` against PROD `prod` (the reset started it). */
export async function untilShadowCompleted(page: Page, n: number, prod: number): Promise<void> {
  await expect
    .poll(
      async () => {
        await decideForTheShadowToCount(page);
        return shadowCompleted(page, n, prod);
      },
      {
        message: `a completed shadow evaluation of v${String(n)} against PROD v${String(prod)}`,
        timeout: 75 * MINUTE,
        intervals: [30_000],
      },
    )
    .toBe(true);
}

/** A person's page, signed in at the moment it is asked for (sessions idle out after 15 min). */
export type SignedIn = () => Promise<Page>;

/**
 * A `SignedIn` for `user` (FT-094): the page it gave last while that session still answers
 * `GET /me` as `user`, otherwise a new sign-in through `open`. `close` ends the last one.
 */
export function signedInWhenAsked(
  user: string,
  open: () => Promise<Page>,
): { page: SignedIn; close: () => Promise<void> } {
  let current: Page | undefined;
  return {
    page: async () => {
      if (current !== undefined) {
        const me = await current.request.get(`${API_URL}/api/v1/me`);
        const body = me.ok() ? ((await me.json()) as { user?: { id?: string } }) : {};
        if (body.user?.id === user) return current;
        await current.context().close();
      }
      current = await open();
      return current;
    },
    close: async () => {
      await current?.context().close();
      current = undefined;
    },
  };
}

/**
 * `ensureC14InProd(owner, promoter)` is what a spec calls when it needs C14 in force
 * (`needToKnow.hr.grantedToTeams: [insider-risk]`: pfrei reads `uebaHr`), whichever spec
 * ran before it. "In force" is read from the content PROD runs (`holdsC14` over the
 * compiled value), never from a version number: version 2 is C14, and the analyst version
 * 3 (`config/rbac/next/`, AN-015, AN-026) holds it too (AN-042). When PROD does not hold it
 * (version 1 after the reset) and the version in TEST does, it waits for the shadow
 * evaluation the live reset started (up to 75 minutes after the reset,
 * `VIBESOAR_CONFIG_SHADOW_MIN_*`), has the impact report computed again, sbrunner approves
 * as the owner team and admin2 promotes it, through the same dialogs as 13-config; when
 * PROD holds C14 it only waits until every process loaded that version. 13-config's own
 * steps 3 and 4 are this fixture, step by step. The owner and the promoter sign in before
 * the report is computed again: it must be newer than the last directory sync.
 *
 * C14 in PROD and loaded by every process, whoever made it so (FT-003; FT-020's spec needs
 * it): PROD runs a version that holds C14 (`holdsC14`: version 2, or a later one such as
 * the analyst version 3), or the version in TEST holds it and this call promotes it.
 * `owner` gives sbrunner's page, `promoter` admin2's, each signed in when asked (the wait
 * outlasts an idle session, so a page given before it would be signed out); returns
 * whether this call promoted it. Allow up to 80 minutes on a fresh reset (the shadow
 * evaluation). Sign in the people the impact report should name first (pfrei and esutter):
 * the directory facts come with a sign-in, and 13-config reads the report this promotion
 * reviewed.
 */
export async function ensureC14InProd(owner: SignedIn, promoter: SignedIn): Promise<boolean> {
  const found = await domain(await promoter());
  const prod = num(obj(found["prod"])["version"]);
  expect(prod, "a version of the access rules runs in PROD").toBeGreaterThan(0);
  if (holdsC14((await detailOf(await promoter(), prod))["compiled"])) {
    await loadedEverywhere(await promoter(), prod);
    return false;
  }
  const n = num(obj(found["test"])["version"]);
  expect(n, `PROD runs v${String(prod)} without C14, and no version is in TEST`).toBeGreaterThan(0);
  const candidate = await detailOf(await promoter(), n);
  expect(holdsC14(candidate["compiled"]), `v${String(n)} in TEST holds C14`).toBe(true);
  expect(str(obj(candidate["version"])["status"]), `v${String(n)} waits in TEST`).toBe("in_test");
  await untilShadowCompleted(await promoter(), n, prod);
  const approver = await owner();
  const admin = await promoter();
  await recompute(admin, n);
  await approveAsOwner(approver, n, OWNER_NOTE_C14);
  await expect
    .poll(async () => check(await gateOf(admin, n), "owner_approval")["passed"])
    .toBe(true);
  await promote(admin, n, PROMOTION_C14, { emergency: false });
  await loadedEverywhere(admin, n);
  return true;
}

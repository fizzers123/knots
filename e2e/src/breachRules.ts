import { expect } from "@playwright/test";

import { uvRun } from "./cli";
import {
  approveAsOwner,
  check,
  ensureC14InProd,
  gateOf,
  loadedEverywhere,
  promote,
  recompute,
  type SignedIn,
  untilShadowCompleted,
} from "./config";
import { pushContent } from "./content";

export const OWNER_NOTE_BREACH =
  "CISO office: the DPO teams work their own breaches, Insider Risk its cases, HR and Legal only their steps; no other approver gains.";
export const PROMOTION_BREACH =
  "Personal-data breaches (ADR 0028 PD7) and insider risk cases (ADR 0029): owner-approved by the CISO office, shadow evaluation reviewed.";

/** `scripts/demo_config.py --breach-rules` exits 3 while PROD does not run C14. */
const WAITING_FOR_C14 = 3;

export interface BreachRules {
  version: number;
  status: string;
  prod: number;
}

function lastLines(text: string): string {
  return text.trim().split("\n").slice(-3).join(" / ");
}

/** Step 1, or what is there already: the version, its status and the PROD version. */
export function breachRules(): BreachRules | "waiting" {
  const done = uvRun(["python", "scripts/demo_config.py", "--breach-rules"]);
  if (done.status === WAITING_FOR_C14) return "waiting";
  const line = done.stdout.split("\n").find((l) => l.startsWith("breach-rules version="));
  const found = /version=(\d+) status=([a-z_]+) prod=(\d+)/.exec(line ?? "");
  if (done.status !== 0 || found === null) {
    throw new Error(
      `demo_config.py --breach-rules: exit ${String(done.status)}: ${lastLines(done.stderr)}`,
    );
  }
  return { version: Number(found[1]), status: String(found[2]), prod: Number(found[3]) };
}

/**
 * The analyst rules as rbac demo version 3 (AN-015, ADR 0028 PD7; AN-026, ADR 0029: the
 * breach and the insider rules in one version), as a fixture of 22-breach and 23-insider
 * and the operator `breaches.op.ts`.
 *
 * The rules come after the demo change C14: only one version is in TEST at a time, and C14
 * waits there for its live owner approval (13-config, `ensureC14InProd`). Then, with the
 * real people and the real shadow window:
 *
 *  1. `scripts/demo_config.py --breach-rules`: admin1 commits `config/rbac/next/` (the
 *     analyst version: AN-010's breach and AN-020's insider rules), syncs and deploys it to
 *     TEST with its justification; the commit is fetched into the stack's content repository;
 *  2. its shadow evaluation against PROD completes (`VIBESOAR_CONFIG_SHADOW_MIN_*`: 1 h and 1
 *     decision on the e2e stacks, 24 h and 1000 elsewhere);
 *  3. admin2 computes the impact report again, sbrunner (CISO office) approves as the owner
 *     team (no approver outside the DPO teams gains; HR, Legal, Insider Risk and the
 *     auditors gain only the insider rules' own), admin2 promotes it, every process
 *     loads it.
 *
 * On a fresh reset both windows add up: at least 2 h on the e2e stacks, 48 h elsewhere.
 * Idempotent: a version already in PROD is reported done.
 *
 * The breach rules in PROD and loaded by every process, whoever made it so. `owner` gives
 * sbrunner's page, `promoter` admin2's, each signed in when asked. Sign in the DPOs and
 * auditor1 first: the impact report names the people whose teams the directory knows.
 * Returns whether this call promoted it. Allow up to 160 minutes on a fresh reset.
 */
export async function ensureBreachRulesInProd(
  owner: SignedIn,
  promoter: SignedIn,
): Promise<boolean> {
  let state = breachRules();
  if (state === "waiting") {
    await ensureC14InProd(owner, promoter);
    state = breachRules();
  }
  if (state === "waiting") throw new Error("PROD does not run C14 after ensureC14InProd");
  if (state.status === "in_prod" || state.status === "degraded") return false;
  expect(state.status, `rbac v${String(state.version)} waits in TEST`).toBe("in_test");
  pushContent();
  const n = state.version;
  await untilShadowCompleted(await promoter(), n, state.prod);
  const approver = await owner();
  const admin = await promoter();
  await recompute(admin, n);
  await approveAsOwner(approver, n, OWNER_NOTE_BREACH);
  await expect
    .poll(async () => check(await gateOf(admin, n), "owner_approval")["passed"])
    .toBe(true);
  await promote(admin, n, PROMOTION_BREACH, { emergency: false });
  await loadedEverywhere(admin, n);
  return true;
}

/**
 * The live breach stories (PD9, `scripts/demo_config.py --breach-stories`); its report
 * lines (ids and states only). The breaches of SEC-INC-48213 and SEC-INC-48226
 * (vibesoar_db.seed.demo.breaches), each step as the person the story names, through the
 * API's service layer.
 */
export function playBreachStories(): string[] {
  const done = uvRun(["python", "scripts/demo_config.py", "--breach-stories"]);
  if (done.status !== 0) {
    throw new Error(
      `demo_config.py --breach-stories: exit ${String(done.status)}: ${lastLines(done.stderr)}`,
    );
  }
  return done.stdout.split("\n").filter((l) => l.startsWith("sec-inc-"));
}

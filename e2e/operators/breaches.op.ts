import { test } from "@playwright/test";

import { ensureBreachRulesInProd, playBreachStories } from "../src/breachRules";
import { signedInWhenAsked } from "../src/config";
import { cast, person } from "../src/people";
import { keepInsiderCasesWorkable } from "./insiderReviews";
import { InsiderReviewUi } from "./insiderUi";
import { signIn } from "./session";
import { Cast } from "./world";

/**
 * The breach demo (AN-015, ADR 0028 PD7, PD9), played by the people who make it.
 *
 *  1. The analyst rules, rbac demo version 3 (`e2e/src/breachRules.ts`: the breach and the
 *     insider rules, AN-026): after C14 (played
 *     first when it still waits in TEST), admin1 commits and deploys them, their shadow
 *     window passes (24 h and 1000 decisions outside the e2e stacks), sbrunner approves as
 *     the owner team, admin2 promotes them.
 *  2. The live breach stories (`scripts/demo_config.py --breach-stories`): R. Keller opens
 *     the breach of SEC-INC-48213, N. Marti assesses it, A. Brunold signs it off and
 *     approves the FDPIC draft and the letter, N. Marti records the submission and the
 *     350 letters and closes it; K. Zimmermann opens the breach of SEC-INC-48226 for the
 *     subsidiary, L. Schmit (cid-cleared, AN-046) takes and assesses it, P. Wagner signs it
 *     off and approves the GDPR Art. 33 draft and the letter, L. Schmit records the
 *     notification and the 140 letters and closes it.
 *  3. AN-103: the seeded insider cases a story works (SEC-ITP-48203, SEC-ITP-48201) get
 *     their review date extended as far as needed, now that the insider rules are in PROD:
 *     P. Frei asks, M. Kessler approves (`insiderReviews.ts`). demo-play does the same
 *     when the rules are in PROD already.
 *
 * AN-045: the DPOs, sbrunner, the auditor and admin2 sign in with no role; the sign-in
 * helpers switch their work role on with the step-up (src/roles.ts, WORK_ROLES), HR and
 * Legal theirs once the analyst version configures the case roles.
 *
 * Repeatable: what is done is reported done. A shadow window that has not passed yet fails
 * with the hours it still needs, after the 75 minutes the e2e stacks need at most. Run it
 * after `make demo-play` (the stories need SEC-INC-48226, an operator item):
 *
 *   pnpm --filter @vibesoar/e2e exec playwright test -c operators/playwright.config.ts breaches.op.ts
 */
const BREACH_DEMO_TIMEOUT_MS = 180 * 60_000;

/**
 * The people the impact report names sign in first: the directory knows their teams then.
 * AN-026: HR, Legal and Insider Risk too: the same version brings the insider rules.
 */
const NAMED_BY_THE_IMPACT_REPORT = [
  "nmarti",
  "abrunold",
  "lschmit",
  "pwagner",
  "hbaer",
  "ylang",
  "mkessler",
  "pfrei",
  "auditor1",
] as const;

test("the breach rules in PROD, then the live breach stories", async ({ browser }) => {
  test.setTimeout(BREACH_DEMO_TIMEOUT_MS);
  const first = cast();
  for (const login of NAMED_BY_THE_IMPACT_REPORT) {
    await first.page(browser, login);
  }
  await first.close();
  const owner = signedInWhenAsked("sbrunner", async () =>
    (await signIn(browser, "sbrunner")).newPage(),
  );
  const promoter = signedInWhenAsked("admin2", async () => (await person(browser, "admin2")).page);
  try {
    const promoted = await ensureBreachRulesInProd(owner.page, promoter.page);
    console.log(`breaches: the breach rules ${promoted ? "promoted" : "already in PROD"}`);
  } finally {
    await owner.close();
    await promoter.close();
  }
  for (const line of playBreachStories()) console.log(`breaches: ${line}`);
  const operators = new Cast(browser);
  try {
    const reviews = await keepInsiderCasesWorkable(new InsiderReviewUi(operators), {
      rulesInProd: true,
      now: () => new Date(),
    });
    for (const r of reviews) {
      console.log(`breaches: ${r.caseId} review date ${r.status}, ${r.error ?? r.note}`);
    }
    const failed = reviews.filter((r) => r.status === "failed").map((r) => r.caseId);
    if (failed.length > 0) throw new Error(`the review date of ${failed.join(", ")} failed`);
  } finally {
    await operators.close();
  }
});

import { test } from "@playwright/test";

import { BROKEN, FIX, FLOW, FLOW_REPO, commitBroken, commitFix } from "./showcase";

/**
 * make demo-showcase STEP=broken|fix (LV-030): stage one prepared commit of add-on D for a
 * live demo, by hand. It only commits as admin1 in the demo content repository
 * (showcase.ts, var/flows-repo), fetches the commit into the stack's content repository
 * (NB-060), and prints what to do next in the UI; it never syncs, deploys, runs
 * scenarios, starts a shadow run or promotes. Repeatable: a commit that
 * exists is reused. The full automated run stays `make demo-showcase` without STEP.
 */
const NEXT: Record<"broken" | "fix", readonly string[]> = {
  broken: [
    "Window G (admin1): Platform > Capabilities > Sync from repository.",
    "Detection > silver-defender-xdr.ipynb: Deploy to TEST… on the new version; the worker",
    "runs its scenarios (D1, D2). The scenario credential-stealer fails; window H (admin2):",
    "the promotion checklist names it and Promote to PROD… stays disabled.",
    "Then: make demo-showcase STEP=fix",
  ],
  fix: [
    "Window G (admin1): Sync from repository, Deploy to TEST… on the new version of",
    "silver-defender-xdr.ipynb: every scenario passes (D3).",
    "Window H (admin2): Start a shadow run against PROD on the version's card; it waits",
    "for about 3 PROD batches (D4).",
    "Then admin2 promotes it (D5) and the PROD canary turns green (D6).",
  ],
};

test("stage a showcase commit", () => {
  const step = process.env["SHOWCASE_STEP"];
  if (step !== "broken" && step !== "fix") {
    throw new Error("SHOWCASE_STEP must be broken or fix (make demo-showcase STEP=broken|fix)");
  }
  const sha = step === "broken" ? commitBroken() : commitFix();
  const lines = [
    `demo-showcase ${step}: admin1 committed "${step === "broken" ? BROKEN : FIX}"`,
    `  flow ${FLOW} (detection/silver-${FLOW}), commit ${sha.slice(0, 12)}, repository ${FLOW_REPO}`,
    "  Nothing was synced, deployed or promoted. Next, in the web app:",
    ...NEXT[step].map((line) => `  - ${line}`),
  ];
  process.stdout.write(`${lines.join("\n")}\n`);
});

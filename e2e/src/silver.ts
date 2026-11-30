import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import {
  type Cell,
  FLOWS_REPO,
  cellLines,
  cellText,
  commitAsAdmin1,
  commitWithSubject,
  pushContent,
} from "./content";
import {
  type Client,
  type JsonObject,
  XDR_SILVER,
  deploy,
  list,
  num,
  obj,
  str,
  sync,
  until,
  versions,
} from "./notebooks";

/** The moved flow's id: the Silver notebook continues the history of flow defender-xdr. */
export const XDR_FLOW = "defender-xdr";
export const SILVER_CANDIDATE =
  "detection: silver-defender-xdr, the promotion checklist's candidate (NB-071 e2e)";
export const SILVER_JUSTIFICATION =
  "The Defender XDR flow names the review it went through before PROD; the code is " +
  "unchanged, so the shadow run against PROD shows the same signals (NB-071 e2e).";
const MINUTE = 60_000;
const NOTEBOOK_FILE = "capabilities/detection/silver/silver-defender-xdr.ipynb";

/** admin1's commit of the candidate (once), then the push; its SHA. */
export function commitSilverCandidate(): string {
  const known = commitWithSubject(SILVER_CANDIDATE);
  if (known !== undefined) {
    pushContent();
    return known;
  }
  const path = resolve(FLOWS_REPO, NOTEBOOK_FILE);
  const notebook = JSON.parse(readFileSync(path, "utf8")) as { cells: Cell[] };
  const code = notebook.cells.find(
    (c) => c.cell_type === "code" && cellText(c).includes("import knots"),
  );
  if (code === undefined) throw new Error(`${NOTEBOOK_FILE} has no cell that imports knots`);
  code.source = cellLines(
    `# Reviewed with its scenarios and a shadow run against PROD (NB-071 e2e).\n${cellText(code)}`,
  );
  writeFileSync(path, `${JSON.stringify(notebook, null, 1)}\n`);
  const sha = commitAsAdmin1(SILVER_CANDIDATE, [NOTEBOOK_FILE]);
  pushContent();
  return sha;
}

async function byCommit(client: Client, sha: string): Promise<JsonObject | undefined> {
  return (await versions(client, XDR_SILVER)).find((v) => str(v["commitSha"]) === sha);
}

/**
 * admin2 (LR-2: not the author or the deployer) compares the candidate on the next PROD
 * batches, unless a shadow run is still open.
 */
async function ensureShadowRun(promoter: Client, n: number, sha: string): Promise<void> {
  const runs = list(await promoter.get(`/flows/${XDR_FLOW}/versions/${String(n)}/shadow-runs`)).map(
    obj,
  );
  if (!runs.some((r) => r["recorded"] !== true)) {
    await promoter.post(`/flows/${XDR_FLOW}/versions/${String(n)}/shadow-runs`, {
      commitSha: sha,
      batches: 3,
    });
  }
}

/**
 * A Silver candidate of the Defender XDR flow, staged as the demo's terminal and admin1
 * would (NB-071, 06-admin): one comment in `capabilities/detection/silver/silver-defender-xdr.ipynb`
 * (so it behaves exactly as PROD), admin1's commit, the push into the stack's content
 * repository, admin1's sync and deploy to TEST with a justification; the worker runs its
 * test, TEST pipeline and scenarios; admin2 (not the author, LR-2) starts its shadow run
 * on the next PROD batches. Every step through the API's real gates; idempotent on the
 * same world (an existing commit, version, deployment or shadow run is reused).
 *
 * The candidate in TEST with a shadow run started by `promoter`; its version number.
 */
export async function stageSilverCandidate(author: Client, promoter: Client): Promise<number> {
  const sha = commitSilverCandidate();
  if ((await byCommit(author, sha)) === undefined) await sync(author);
  const tested = await until("the candidate's notebook test", 10 * MINUTE, async () => {
    const found = await byCommit(author, sha);
    return found !== undefined && str(found["status"]) !== "draft" ? found : undefined;
  });
  const n = num(tested["version"]);
  if (str(tested["status"]) === "validated") {
    await deploy(
      author,
      XDR_SILVER,
      n,
      SILVER_JUSTIFICATION,
      "NB-071 e2e: the candidate goes through TEST first.",
    );
  }
  const status = str((await byCommit(author, sha))?.["status"]);
  const promotedOnAnEarlierRunOfTheSameWorld = status !== "in_test";
  if (promotedOnAnEarlierRunOfTheSameWorld) return n;
  await ensureShadowRun(promoter, n, sha);
  return n;
}

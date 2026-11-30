import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import { pushContent } from "../src/content";
import { REPO_ROOT } from "./files";

/**
 * The showcase's prepared changes (docs/demo-script.md, chapter D): two commits by admin1
 * in the demo content repository (`var/flows-repo`, LOCAL DEV ONLY, outside this
 * repository's history), each fetched into the stack's content repository afterwards
 * (NB-076, NB-060: the API and the worker read their own volume). Local git, like a
 * developer at the bank would commit to the content repository. Since NB-060 the Defender
 * XDR flow is the Silver notebook `capabilities/detection/silver/silver-defender-xdr.ipynb`
 * (ND13: it continues the history of flow `defender-xdr`).
 */
export const FLOW = "defender-xdr";
export const BROKEN = "defender-xdr: drop the IP evidence (it duplicates the device's address)";
export const FIX = "defender-xdr: keep the IP evidence; the MITRE tactic in the title";

/** The demo content repository on the host (pushed into the stack after each commit). */
export const FLOW_REPO = resolve(
  REPO_ROOT,
  process.env["VIBESOAR_FLOWS_REPOSITORY"] ?? "var/flows-repo",
);

/** The flow's notebook and its test, in the capability folder (NB-030, NB-060). */
export const NOTEBOOK_STEM = `silver-${FLOW}`;
const NOTEBOOK = `capabilities/detection/silver/${NOTEBOOK_STEM}.ipynb`;
const TEST = `capabilities/detection/tests/test_silver_${FLOW.replace(/-/g, "_")}.py`;

function git(...args: string[]): string {
  const result = spawnSync("git", ["-C", FLOW_REPO, ...args], {
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "admin1",
      GIT_AUTHOR_EMAIL: "admin1@privatbank.example",
      GIT_COMMITTER_NAME: "admin1",
      GIT_COMMITTER_EMAIL: "admin1@privatbank.example",
    },
  });
  if (result.status !== 0) throw new Error(`git ${args[0] ?? ""} failed: ${result.stderr.trim()}`);
  return result.stdout.trim();
}

interface Cell {
  cell_type: string;
  source: string | string[];
  [key: string]: unknown;
}

function lines(text: string): string[] {
  const parts = text.split("\n");
  return parts
    .map((line, i) => (i < parts.length - 1 ? `${line}\n` : line))
    .filter((l) => l !== "");
}

/** Replaces `from` with `to` in the notebook's code cells; fails if it is not there. */
function editNotebook(edits: readonly [string, string][]): void {
  const path = resolve(FLOW_REPO, NOTEBOOK);
  const notebook = JSON.parse(readFileSync(path, "utf8")) as { cells: Cell[] };
  for (const [from, to] of edits) {
    const cell = notebook.cells.find((c) =>
      (Array.isArray(c.source) ? c.source.join("") : c.source).includes(from),
    );
    if (cell === undefined) throw new Error(`${NOTEBOOK} has no cell with the expected code`);
    const source = Array.isArray(cell.source) ? cell.source.join("") : cell.source;
    cell.source = lines(source.replace(from, to));
  }
  writeFileSync(path, `${JSON.stringify(notebook, null, 1)}\n`);
}

function editFile(file: string, edits: readonly [string, string][]): void {
  const path = resolve(FLOW_REPO, file);
  let text = readFileSync(path, "utf8");
  for (const [from, to] of edits) {
    if (!text.includes(from)) throw new Error(`${file} does not contain the expected text`);
    text = text.replace(from, to);
  }
  writeFileSync(path, text);
}

function commit(message: string): string {
  git("add", NOTEBOOK, TEST);
  git("commit", "-q", "-m", message);
  const sha = git("rev-parse", "HEAD");
  pushContent();
  return sha;
}

/** The SHA of the newest commit with this message, if the showcase made it already. */
export function committed(message: string): string | undefined {
  const found = git("log", "--format=%H %s", "-n", "50");
  return found
    .split("\n")
    .map((line) => [line.slice(0, 40), line.slice(41)] as const)
    .find(([, subject]) => subject === message)?.[0];
}

const IP_BRANCH =
  "        elif evidence.odata_type == IP:\n            found.append(ip_ref(evidence.ip_address))\n";
const EXPECTED_IP = '            "ip:203.0.113.47",\n';

/**
 * "broken": the defender-xdr flow drops the IP evidence, and its author adapted the
 * flow test to it, so the unit test still passes at 100%. Only the effect test (the
 * scenario "credential stealer", which expects the C2 address) catches it.
 */
export function commitBroken(): string {
  const known = committed(BROKEN);
  if (known !== undefined) {
    pushContent();
    return known;
  }
  editNotebook([
    [IP_BRANCH, ""],
    ["    ip_ref,\n", ""],
    ['\nIP = "#microsoft.graph.security.ipEvidence"', ""],
  ]);
  editFile(TEST, [[EXPECTED_IP, ""]]);
  return commit(BROKEN);
}

/**
 * "fix": back to the flow before the broken commit, then the IP evidence is back, plus a
 * real improvement: the alert's MITRE tactic in the title of a device alert
 * ("… (CredentialAccess) on LAPTOP-ZH-0412"). The shadow run shows exactly that:
 * `changed: title`.
 */
export function commitFix(): string {
  const known = committed(FIX);
  if (known !== undefined) {
    pushContent();
    return known;
  }
  const broken = committed(BROKEN);
  if (broken === undefined) throw new Error("the broken change is not committed yet");
  git("checkout", `${broken}~1`, "--", NOTEBOOK, TEST);
  editNotebook([
    [
      '    on = f"on {device.split(\':\', 1)[1].upper()}" if device else ""\n',
      '    on = f"on {device.split(\':\', 1)[1].upper()}" if device else ""\n' +
        "    # The MITRE tactic tells the analyst at a glance what happened on the device.\n" +
        '    tag = f"({payload.category})" if device and payload.category else ""\n',
    ],
    [
      '        "title": title(payload.title, on),\n',
      '        "title": title(payload.title, tag, on),\n',
    ],
  ]);
  editFile(TEST, [
    [
      '"title": "Suspicious credential access on LAPTOP-ZH-0412",',
      '"title": "Suspicious credential access (CredentialAccess) on LAPTOP-ZH-0412",',
    ],
  ]);
  return commit(FIX);
}

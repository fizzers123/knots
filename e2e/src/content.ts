import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, isAbsolute, resolve } from "node:path";

import { REPO_ROOT } from "./cli";

function fromRoot(path: string): string {
  return isAbsolute(path) ? path : resolve(REPO_ROOT, path);
}

/**
 * The demo content repository on the host (`var/flows-repo`, LOCAL DEV ONLY; compose
 * mounts it into `content-repo`), as the demo's terminal uses it: admin1 commits there,
 * then the commit is fetched into the stack's own content repository (NB-076, NB-060: the
 * API and the worker never read the host's checkout).
 */
export const FLOWS_REPO = fromRoot(process.env["VIBESOAR_FLOWS_REPOSITORY"] ?? "var/flows-repo");

/** admin1 as the content repository's commits name him (VIBESOAR_FLOWS_AUTHOR_DOMAINS). */
const AUTHOR = { name: "Platform Admin", email: "admin1@privatbank.example" } as const;

export interface Done {
  status: number | null;
  stdout: string;
  stderr: string;
}

function spawn(command: string, args: readonly string[], cwd: string, timeout: number): Done {
  const done = spawnSync(command, args, {
    cwd,
    encoding: "utf8",
    timeout,
    maxBuffer: 16 * 1024 * 1024,
    env: {
      ...process.env,
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_TERMINAL_PROMPT: "0",
      GIT_AUTHOR_NAME: AUTHOR.name,
      GIT_AUTHOR_EMAIL: AUTHOR.email,
      GIT_COMMITTER_NAME: AUTHOR.name,
      GIT_COMMITTER_EMAIL: AUTHOR.email,
      KNOTS_CONTENT_FETCH: "fast-forward",
    },
  });
  return { status: done.status, stdout: done.stdout, stderr: done.stderr };
}

/** git in the content repository as admin1; throws with the end of stderr on a failure. */
export function contentGit(...args: string[]): string {
  const done = spawn(
    "git",
    ["-C", FLOWS_REPO, "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...args],
    REPO_ROOT,
    60_000,
  );
  if (done.status !== 0) {
    throw new Error(`git ${args[0] ?? ""} failed: ${done.stderr.trim().slice(-400)}`);
  }
  return done.stdout.trim();
}

/** The SHA of the newest commit with exactly this subject, if there is one. */
export function commitWithSubject(subject: string): string | undefined {
  return contentGit("log", "--format=%H %s", "-n", "200")
    .split("\n")
    .map((line) => [line.slice(0, 40), line.slice(41)] as const)
    .find(([, s]) => s === subject)?.[0];
}

/** Stages `paths` and commits them as admin1 with `subject`; the new head. */
export function commitAsAdmin1(subject: string, paths: readonly string[]): string {
  contentGit("add", "--", ...paths);
  contentGit("commit", "-q", "-m", subject);
  return contentGit("rev-parse", "HEAD");
}

/**
 * The command that fetches the repository's `main` into the stack's content repository:
 * `DEMO_CONTENT_PUSH` when set (empty: the processes read `var/flows-repo` themselves, as
 * under `make dev`), else the reset's compose command built from the same variables
 * (`COMPOSE_PROJECT_NAME`, `DEMO_COMPOSE_OVERLAY`, `DEMO_ENV_FILE`). Keep it alike with
 * the builders of `scripts/demo_reset.sh` and `scripts/homelab/lib.sh` (`export_reset_env`):
 * `DEMO_COMPOSE_OVERLAY` is a list separated by ":" as in `COMPOSE_FILE`, one `-f` each
 * (AN-067).
 */
export function pushCommand(): string[] {
  const given = process.env["DEMO_CONTENT_PUSH"];
  if (given !== undefined) return given.trim() === "" ? [] : given.trim().split(/\s+/);
  const envFile = process.env["DEMO_ENV_FILE"] ?? ".env";
  const overlays = (process.env["DEMO_COMPOSE_OVERLAY"] ?? "")
    .split(":")
    .filter((overlay) => overlay !== "");
  return [
    "docker",
    "compose",
    "-f",
    "infra/docker-compose.yml",
    ...overlays.flatMap((overlay) => ["-f", overlay]),
    "--env-file",
    envFile,
    ...(envFile === ".env" && existsSync(resolve(REPO_ROOT, ".env.local-dev"))
      ? ["--env-file", ".env.local-dev"]
      : []),
    "--profile",
    "full",
    "run",
    "--rm",
    "-T",
    "-e",
    "KNOTS_CONTENT_FETCH",
    "content-repo",
  ];
}

/**
 * Fetches the content repository's `main` into the stack (fast-forward only). The push is
 * the reset's own command (`DEMO_CONTENT_PUSH` of scripts/demo_reset.sh and
 * scripts/demo_capabilities.py): the one-shot compose service `content-repo` with
 * `KNOTS_CONTENT_FETCH=fast-forward`, which refuses when `main` moved in the volume (for
 * example by a draft's submit). Without it the API answers 409 `repository_unavailable`
 * and a sync registers nothing.
 */
export function pushContent(): void {
  const argv = pushCommand();
  const [command, ...args] = argv;
  if (command === undefined) return;
  const done = spawn(command, args, REPO_ROOT, 5 * 60_000);
  if (done.status !== 0) {
    const tail = done.stderr.trim().split("\n").slice(-3).join(" / ");
    throw new Error(`the push into the stack's content repository failed: ${tail}`);
  }
}

/**
 * One demo change of NB-051 (scripts/demo_capabilities/detection/), as
 * `scripts/demo_capabilities.py` names it (`CHANGES`).
 */
export interface DemoChange {
  stem: string;
  files: readonly string[];
  message: string;
  justification: string;
}

export const DEMO_CHANGES = {
  bronze: {
    stem: "bronze-defender-xdr",
    files: [
      "bronze/bronze-defender-xdr.ipynb",
      "tests/test_bronze_defender_xdr.py",
      "fixtures/defender-xdr/alerts_v2.json",
      "scenarios/bronze-defender-xdr/alert-sent-again-is-read-once.yaml",
    ],
    message:
      "capabilities: detection/bronze-defender-xdr v2, the alerts in Graph's own shape (K16)",
    justification:
      "Defender XDR is read as the Graph security API answers it: alerts by $filter with " +
      "next links, mapped from the alert's own id and createdDateTime instead of the mock " +
      "world's annotation. Read shadow against PROD before the promotion.",
  },
  act: {
    stem: "act-defender-endpoint-endpoint-isolate",
    files: [
      "act/act-defender-endpoint-endpoint-isolate.ipynb",
      "tests/test_act_defender_endpoint_endpoint_isolate.py",
      "fixtures/defender-endpoint/machines_by_name.json",
      "fixtures/defender-endpoint/machines_by_name_none.json",
      "fixtures/defender-endpoint/machines_by_name_two.json",
      "fixtures/defender-endpoint/machine_isolate.json",
      "scenarios/act-defender-endpoint-endpoint-isolate/isolate-by-name.yaml",
      "scenarios/act-defender-endpoint-endpoint-isolate/reimaged-name-refused.yaml",
    ],
    message:
      "capabilities: detection/act-defender-endpoint-endpoint-isolate v2, look the machine " +
      "up by name, then isolate it (K16)",
    justification:
      "endpoint.isolate as Defender for Endpoint needs it: the machine looked up by its " +
      "name, isolated by its machine id, and refused when the name is not unique. An " +
      "action change: the CISO office approves it as owner before the promotion.",
  },
} as const satisfies Record<string, DemoChange>;

const CHANGES_DIR = resolve(REPO_ROOT, "scripts/demo_capabilities/detection");

/**
 * admin1's commit of a demo change over `capabilities/detection/` (the files of
 * `scripts/demo_capabilities/detection/`, as `demo_capabilities.py --changes` commits
 * them), then the push. Nothing is committed when the folder holds them already (that
 * script or an earlier run made the commit); the push runs either way.
 */
export function commitDemoChange(change: DemoChange): string | undefined {
  const folder = resolve(FLOWS_REPO, "capabilities/detection");
  const changed: string[] = [];
  for (const file of change.files) {
    const source = resolve(CHANGES_DIR, file);
    const target = resolve(folder, file);
    const wanted = readFileSync(source);
    if (existsSync(target) && readFileSync(target).equals(wanted)) continue;
    mkdirSync(dirname(target), { recursive: true });
    cpSync(source, target);
    changed.push(`capabilities/detection/${file}`);
  }
  const made = changed.length === 0 ? undefined : commitAsAdmin1(change.message, changed);
  pushContent();
  return made;
}

export interface Cell {
  cell_type: string;
  source: string | string[];
  [key: string]: unknown;
}

export function cellText(cell: Cell): string {
  return Array.isArray(cell.source) ? cell.source.join("") : cell.source;
}

/** The text as a notebook's `source` list (one string per line, newline kept). */
export function cellLines(text: string): string[] {
  const parts = text.split("\n");
  return parts
    .map((line, i) => (i < parts.length - 1 ? `${line}\n` : line))
    .filter((line) => line !== "");
}

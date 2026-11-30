import { spawnSync } from "node:child_process";
import { resolve } from "node:path";

export const REPO_ROOT = resolve(import.meta.dirname, "../..");

export interface CliResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

/**
 * Runs the repository's CLIs (uv run vs-audit ...) from the repository root, like the
 * demo's terminal. The database URL comes from .env, as in the runbook.
 */
export function uvRun(args: readonly string[]): CliResult {
  const result = spawnSync("uv", ["run", ...args], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    timeout: 120_000,
    maxBuffer: 64 * 1024 * 1024,
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

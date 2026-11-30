import { resolve } from "node:path";

/**
 * Where the operators read and write (git-ignored var/): the live plan of the reset,
 * their sessions and the report of demo-play.
 */
export const REPO_ROOT = resolve(import.meta.dirname, "../..");

/** `DEMO_VAR_DIR` of scripts/demo_reset.sh, relative to the repository root. */
export const VAR_DIR = resolve(REPO_ROOT, process.env["DEMO_VAR_DIR"] ?? "var");

export const OPERATOR_DIR = resolve(VAR_DIR, "operators");

/** The plan the reset writes; `KNOTS_PLAN_FILE` inside an operator turn. */
export const PLAN_FILE = resolve(
  REPO_ROOT,
  process.env["KNOTS_PLAN_FILE"] ?? resolve(VAR_DIR, "live-plan.json"),
);

export const PLAY_REPORT = resolve(VAR_DIR, "demo-play-report.json");
export const SHOWCASE_REPORT = resolve(VAR_DIR, "demo-showcase-report.json");
export const CONNECTORS_REPORT = resolve(VAR_DIR, "demo-connectors-report.json");

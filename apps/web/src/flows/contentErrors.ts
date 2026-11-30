import { ApiError } from "../shell/api";

/**
 * Catalog key explaining a refused start of a scenario or shadow run, or a rollback
 * (LV-012, LV-013), from the contract code and `details.reason` only, never the server's
 * message.
 */
export function contentErrorKey(error: unknown): string | undefined {
  if (!(error instanceof ApiError)) return undefined;
  switch (error.reason ?? error.code) {
    case "scenario_runs_running":
      return "flows.tests.error.scenariosRunning";
    case "stale_commit":
      return "flows.tests.error.staleCommit";
    case "no_scenarios":
      return "flows.tests.error.noScenarios";
    case "scenario_invalid":
      return "flows.tests.error.scenarioInvalid";
    case "not_in_test":
      return "flows.tests.error.notInTest";
    case "no_prod_version":
      return "flows.tests.error.noProdVersion";
    case "flow_disabled":
      return "flows.tests.error.flowDisabled";
    case "shadow_run_running":
      return "flows.tests.error.shadowRunning";
    case "retired":
      return "flows.tests.error.retired";
    case "not_degraded":
      return "flows.rollback.error.notDegraded";
    case "no_previous_version":
      return "flows.rollback.error.noPreviousVersion";
    case "version_mismatch":
      return "flows.rollback.error.versionMismatch";
    case "refused_by_database":
      return "flows.rollback.error.refusedByDatabase";
    default:
      return undefined;
  }
}

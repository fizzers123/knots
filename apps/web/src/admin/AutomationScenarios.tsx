import { queryOptions, useQuery } from "@tanstack/react-query";
import {
  listAutomationScenarioRuns,
  listAutomationScenarios,
  schemas,
} from "@vibesoar/contracts-ts";
import { useId } from "react";

import { ScenarioCard } from "../flows/ContentTests";
import { RUN_POLL_MS } from "../flows/contentApi";
import { countScenarios, scenarioResults } from "../flows/contentChecks";
import { ShortSha } from "../flows/parts";
import { useT } from "../i18n";
import { callApi } from "../shell/api";
import styles from "./Admin.module.css";
import { automationsQueryKey } from "./api";

function scenariosQueryOptions(ruleId: string) {
  return queryOptions({
    queryKey: [...automationsQueryKey, ruleId, "scenarios"] as const,
    queryFn: ({ signal }) =>
      callApi(listAutomationScenarios(ruleId, { signal }), schemas.ListAutomationScenariosResponse),
  });
}

function scenarioRunsQueryOptions(ruleId: string) {
  return queryOptions({
    queryKey: [...automationsQueryKey, ruleId, "scenario-runs"] as const,
    queryFn: ({ signal }) =>
      callApi(
        listAutomationScenarioRuns(ruleId, { environment: "TEST", limit: 50 }, { signal }),
        schemas.ListAutomationScenarioRunsResponse,
      ),
    refetchInterval: (query) =>
      query.state.data?.items.some((run) => run.status === "running") === true
        ? RUN_POLL_MS
        : false,
  });
}

/**
 * Scenario tests of one automation rule (ADR 0015: rules get scenario tests like flows):
 * each scenario with its expectations and the newest TEST run of the newest commit. Read
 * only here; runs start on TEST after a deploy or from CI. Names and field names only.
 */
export function AutomationScenarios({ ruleId }: { ruleId: string }) {
  const t = useT();
  const headingId = useId();
  const scenarios = useQuery(scenariosQueryOptions(ruleId));
  const runs = useQuery(scenarioRunsQueryOptions(ruleId));
  const newest = [...(runs.data?.items ?? [])].sort((a, b) =>
    b.startedAt.localeCompare(a.startedAt),
  )[0];
  const commitSha = newest?.commitSha;
  const results =
    scenarios.data === undefined
      ? []
      : scenarioResults(scenarios.data, runs.data?.items ?? [], commitSha ?? "");
  const counts = countScenarios(results);
  return (
    <section className={styles.ruleScenarios} aria-labelledby={headingId}>
      <h3 id={headingId} className={styles.h3}>
        {t("admin.scenarios.title")}
      </h3>
      {scenarios.isPending ? <p className={styles.muted}>{t("admin.loading")}</p> : null}
      {scenarios.isError || runs.isError ? (
        <p className={styles.muted}>{t("admin.scenarios.failed")}</p>
      ) : null}
      {scenarios.data?.length === 0 ? (
        <p className={styles.muted}>{t("admin.scenarios.none")}</p>
      ) : null}
      {results.length > 0 ? (
        <>
          <p className={styles.muted}>
            {t("admin.scenarios.summary", { passed: counts.passed, total: counts.total })}{" "}
            {commitSha === undefined ? null : <ShortSha sha={commitSha} />}
          </p>
          <ul className={styles.ruleScenarioList}>
            {results.map((result) => (
              <ScenarioCard key={result.scenario.id} result={result} headingLevel={4} />
            ))}
          </ul>
        </>
      ) : null}
    </section>
  );
}

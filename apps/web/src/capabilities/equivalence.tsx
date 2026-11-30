import { queryOptions, useQuery } from "@tanstack/react-query";
import { listGoldEquivalenceRuns, schemas } from "@vibesoar/contracts-ts";

import { useT } from "../i18n";
import { call } from "./api";
import type { CapabilityName } from "./paths";
import styles from "./Capabilities.module.css";

/**
 * The equivalence runs of a Gold version's evidence (AN-043): each run by its id, as
 * before, with what it found. A passed run says so; "found differences" only for a run
 * that compared outputs and found differing ones; a failed run that compared nothing is
 * named by its code (`capabilities.runCode.<code>`), never as differences. A code the
 * catalog does not know reads as such, never raw. A run the list does not hold (older than
 * the API's 50 newest, or the list unreadable) shows its id alone, as before.
 */
type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;
export type EquivalenceRun = Parsed<typeof schemas.ListGoldEquivalenceRunsResponseItem>;

/** The codes of a failed run that compared nothing, as the worker writes them. */
export const RUN_CODES = [
  "version_mismatch",
  "no_consumer",
  "candidate_failed",
  "gold_not_current",
] as const;
const KNOWN_CODES: ReadonlySet<string> = new Set(RUN_CODES);

export type RunOutcome = { key: string; values?: Record<string, number> };

/** What a finished run found, as a catalog key; `undefined` for a run shown by id alone
 * (still running, or an older failed run without a code that found no differing output). */
export function runOutcome(run: EquivalenceRun): RunOutcome | undefined {
  if (run.status === "passed") {
    return { key: "capabilities.run.passed", values: { compared: run.compared ?? 0 } };
  }
  if (run.status !== "failed") return undefined;
  if (run.code != null) {
    return {
      key: KNOWN_CODES.has(run.code)
        ? `capabilities.runCode.${run.code}`
        : "capabilities.runCode.unknown",
    };
  }
  const differing = run.differing ?? 0;
  const compared = run.compared ?? 0;
  if (compared > 0 && differing > 0) {
    return { key: "capabilities.run.differing", values: { differing, compared } };
  }
  return undefined;
}

export function equivalenceRunsQueryOptions(capability: CapabilityName) {
  return queryOptions({
    queryKey: ["capabilities", "equivalence-runs", capability] as const,
    queryFn: ({ signal }) =>
      call(
        listGoldEquivalenceRuns(capability, { signal }),
        schemas.ListGoldEquivalenceRunsResponse,
      ),
  });
}

/** The evidence's equivalence runs: `ids` from the bundle, outcomes from the run list. */
export function EquivalenceRunList({
  capability,
  title,
  ids,
}: {
  capability: CapabilityName;
  title: string;
  ids: readonly string[];
}) {
  const t = useT();
  const runs = useQuery({
    ...equivalenceRunsQueryOptions(capability),
    enabled: ids.length > 0,
    retry: false,
  });
  const byId = new Map((runs.data ?? []).map((run) => [run.id, run]));
  return (
    <>
      <dt>{title}</dt>
      <dd>
        {ids.length === 0 ? (
          t("capabilities.none")
        ) : (
          <ul className={styles.idList}>
            {ids.map((id) => {
              const found = byId.get(id);
              const outcome = found === undefined ? undefined : runOutcome(found);
              return (
                <li key={id} data-run={id}>
                  <span className={styles.mono}>{id}</span>
                  {outcome === undefined ? null : (
                    <>
                      {" "}
                      <span data-run-outcome={found?.code ?? found?.status}>
                        {t(outcome.key, outcome.values)}
                      </span>
                    </>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </dd>
    </>
  );
}

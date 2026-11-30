import { queryOptions, type QueryClient } from "@tanstack/react-query";
import {
  getControlFramework,
  listControlFrameworks,
  listReportingDeadlines,
  listReportingObligations,
  listReportingRegimes,
  schemas,
} from "@vibesoar/contracts-ts";

import { callApi } from "../shell/api";

export type ControlFramework = ReturnType<typeof schemas.GetControlFrameworkResponse.parse>;
export type Control = ControlFramework["controls"][number];
export type Regime = ReturnType<typeof schemas.ListReportingRegimesResponse.parse>[number];
export type DeadlineItem = ReturnType<typeof schemas.ListReportingDeadlinesResponse.parse>[number];
export type Obligation = ReturnType<typeof schemas.ListReportingObligationsResponse.parse>[number];
export type ComputedDeadline = NonNullable<Obligation["deadlines"]>[number];

/**
 * Query options for the compliance and reporting operations. Every body is validated
 * with the generated zod schema through callApi (NFR-11).
 */
export const complianceKeys = {
  frameworks: ["compliance", "frameworks"] as const,
  framework: (id: string) => ["compliance", "frameworks", id] as const,
  regimes: ["reporting", "regimes"] as const,
  deadlines: ["reporting", "deadlines"] as const,
  obligations: (ticketId: string) => ["reporting", "obligations", ticketId] as const,
};

export const frameworksQueryOptions = queryOptions({
  queryKey: complianceKeys.frameworks,
  queryFn: ({ signal }) =>
    callApi(listControlFrameworks({ signal }), schemas.ListControlFrameworksResponse),
});

export function frameworkQueryOptions(frameworkId: string) {
  return queryOptions({
    queryKey: complianceKeys.framework(frameworkId),
    queryFn: ({ signal }) =>
      callApi(getControlFramework(frameworkId, { signal }), schemas.GetControlFrameworkResponse),
  });
}

/** Regime data changes rarely; it names the rules and criteria. */
export const regimesQueryOptions = queryOptions({
  queryKey: complianceKeys.regimes,
  queryFn: ({ signal }) =>
    callApi(listReportingRegimes({ signal }), schemas.ListReportingRegimesResponse),
  staleTime: 5 * 60_000,
});

export const deadlinesQueryOptions = queryOptions({
  queryKey: complianceKeys.deadlines,
  queryFn: ({ signal }) =>
    callApi(listReportingDeadlines({ signal }), schemas.ListReportingDeadlinesResponse),
});

export function obligationsQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: complianceKeys.obligations(ticketId),
    queryFn: ({ signal }) =>
      callApi(
        listReportingObligations(ticketId, { signal }),
        schemas.ListReportingObligationsResponse,
      ),
  });
}

/** Puts an obligation returned by a mutation into the ticket's cached list. */
export function storeObligation(queryClient: QueryClient, obligation: Obligation): void {
  queryClient.setQueryData<Obligation[]>(
    complianceKeys.obligations(obligation.ticketId),
    (current) => {
      if (current === undefined) return [obligation];
      const found = current.some((o) => o.regimeId === obligation.regimeId);
      return found
        ? current.map((o) => (o.regimeId === obligation.regimeId ? obligation : o))
        : [...current, obligation];
    },
  );
  void queryClient.invalidateQueries({ queryKey: complianceKeys.deadlines });
}

export function ruleName(regime: Regime | undefined, ruleId: string): string {
  return regime?.deadlines.find((rule) => rule.id === ruleId)?.name ?? ruleId;
}

/** In scope with at least one capability and one evidence query. */
export function isCovered(control: Control): boolean {
  return (control.capabilities?.length ?? 0) > 0 && (control.evidenceQueries?.length ?? 0) > 0;
}

export interface Coverage {
  covered: number;
  total: number;
  percent: number;
}

export function coverage(framework: ControlFramework): Coverage {
  const inScope = framework.controls.filter((c) => c.outOfScope !== true);
  const covered = inScope.filter(isCovered).length;
  return {
    covered,
    total: inScope.length,
    percent: inScope.length === 0 ? 0 : Math.round((covered / inScope.length) * 100),
  };
}

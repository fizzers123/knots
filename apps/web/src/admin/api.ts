import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  disableAutomationRule,
  enableAutomationRule,
  getSourceStats,
  listAutomationRules,
  listAutomationRuns,
  schemas,
  type StatsBucket,
} from "@vibesoar/contracts-ts";

import { callApi } from "../shell/api";

export type SourceStatsReport = ReturnType<typeof schemas.GetSourceStatsResponse.parse>;
export type AutomationRuleData = ReturnType<typeof schemas.GetAutomationRuleResponse.parse>;
export type SourceStatsData = SourceStatsReport["sources"][number];
export type AutomationTriggerData = AutomationRuleData["trigger"];
export type AutomationConditionData = NonNullable<AutomationRuleData["conditions"]>[number];
export type AutomationRunPage = ReturnType<typeof schemas.ListAutomationRunsResponse.parse>;

/** Runs shown per rule. */
export const RUNS_LIMIT = 5;

/**
 * Queries and mutations of the admin views: `getSourceStats` (KN-013) and the
 * automation rules (`listAutomationRules`, `enableAutomationRule`,
 * `disableAutomationRule`, `listAutomationRuns`). Every body is validated with the
 * generated zod schema through `callApi` (NFR-11).
 */
export function sourceStatsQueryOptions(bucket: StatsBucket) {
  return queryOptions({
    queryKey: ["admin", "sources", "stats", bucket] as const,
    queryFn: ({ signal }) =>
      callApi(getSourceStats({ bucket }, { signal }), schemas.GetSourceStatsResponse),
  });
}

export const automationsQueryKey = ["admin", "automations"] as const;

export const automationRulesQueryOptions = queryOptions({
  queryKey: automationsQueryKey,
  queryFn: ({ signal }) =>
    callApi(listAutomationRules({ signal }), schemas.ListAutomationRulesResponse),
});

export function automationRunsQueryOptions(ruleId: string) {
  return queryOptions({
    queryKey: [...automationsQueryKey, ruleId, "runs"] as const,
    queryFn: ({ signal }) =>
      callApi(
        listAutomationRuns(ruleId, { limit: RUNS_LIMIT }, { signal }),
        schemas.ListAutomationRunsResponse,
      ),
  });
}

export type ToggleKind = "enable" | "disable";

export interface ToggleInput {
  ruleId: string;
  kind: ToggleKind;
  reason: string;
}

/**
 * Enable (or request it, four-eyes) or disable a rule. The answer replaces the rule in
 * the cached list; the list is refreshed after success and after a refusal alike.
 */
export function useToggleAutomation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ ruleId, kind, reason }: ToggleInput) =>
      kind === "enable"
        ? callApi(enableAutomationRule(ruleId, { reason }), schemas.EnableAutomationRuleResponse)
        : callApi(disableAutomationRule(ruleId, { reason }), schemas.DisableAutomationRuleResponse),
    onSuccess: (rule) => {
      queryClient.setQueryData<AutomationRuleData[]>(automationsQueryKey, (rules) =>
        rules?.map((item) => (item.id === rule.id ? rule : item)),
      );
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey: automationsQueryKey }),
  });
}

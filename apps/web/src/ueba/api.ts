import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  getUserRisk,
  openUserRiskCase,
  schemas,
  type UserRiskCaseCreate,
} from "@vibesoar/contracts-ts";

import { callApiDetailed } from "../findings/sharedApi";

export type UserRisk = ReturnType<typeof schemas.GetUserRiskResponse.parse>;
/** Lists with a default are optional in the parsed type; the page reads them with `?? []`. */
export type RiskScore = NonNullable<UserRisk["scores"]>[number];
export type RiskFactor = RiskScore["factors"][number];
export type RiskPoint = NonNullable<RiskScore["history"]>[number];
export type RiskTicket = NonNullable<UserRisk["tickets"]>[number];
export type RiskEntity = NonNullable<UserRisk["entities"]>[number];

export const userRiskQueryKey = (userId: string) => ["ueba", "risk", userId] as const;

/**
 * The risk page's API (FT-020): `getUserRisk` and `openUserRiskCase`. Every body is
 * validated with the generated zod schema; errors carry a vetted code only.
 */
export function userRiskQueryOptions(userId: string) {
  return queryOptions({
    queryKey: userRiskQueryKey(userId),
    queryFn: ({ signal }) =>
      callApiDetailed(getUserRisk(userId, { signal }), schemas.GetUserRiskResponse),
  });
}

export function useOpenCase(userId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (body: UserRiskCaseCreate) =>
      callApiDetailed(openUserRiskCase(userId, body), schemas.OpenUserRiskCaseResponse),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: userRiskQueryKey(userId) }),
  });
}

import { queryOptions } from "@tanstack/react-query";
import {
  analyseFirewallPath,
  createFirewallChange,
  getEntity,
  getFirewallChange,
  getFirewallRule,
  listFirewallRules,
  previewFirewallChange,
  pushFirewallChange,
  schemas,
  verifyFirewallChange,
  type FirewallChangeCreate,
} from "@vibesoar/contracts-ts";

import { parseStepUp, StepUpRequiredError } from "../access/api";
import { callApi } from "../shell/api";

/** While an assessment is pending, the views ask again this often (SIMPLE S5). */
export const PENDING_POLL_MS = 3_000;

export type FirewallChange = ReturnType<typeof schemas.GetFirewallChangeResponse.parse>;
export type FirewallRule = ReturnType<typeof schemas.GetFirewallRuleResponse.parse>;
export type ChangePreview = ReturnType<typeof schemas.PreviewFirewallChangeResponse.parse>;
export type PushResult = ReturnType<typeof schemas.PushFirewallChangeResponse.parse>;
export type PathResult = ReturnType<typeof schemas.AnalyseFirewallPathResponse.parse>;

/**
 * Query options and calls of the firewall views. Every response is validated by callApi
 * with the generated zod schema (NFR-11); the decision inside an entity's attributes is
 * read defensively by `readDecision`. FT-010 adds the proposal: rule reads, the preview,
 * the proposal itself, push (with a step-up) and verify.
 *
 * Under the ticket page's prefix `["ticket", id]`, refreshed with the work item.
 */
export function firewallChangeQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: ["ticket", ticketId, "firewallChange"] as const,
    queryFn: ({ signal }) =>
      callApi(getFirewallChange(ticketId, { signal }), schemas.GetFirewallChangeResponse),
    retry: false,
  });
}

/** Same key as the entity drawer's entity, so both share one request. */
export function recordQueryOptions(entityId: string) {
  return queryOptions({
    queryKey: ["entities", "entity", entityId],
    queryFn: ({ signal }) =>
      callApi(
        getEntity(encodeURIComponent(entityId).replace(/%3A/gi, ":"), { signal }),
        schemas.GetEntityResponse,
      ),
  });
}

/** The rules the caller may see; the same key as the `/rules/<n>` page's list. */
export const firewallRulesQueryOptions = queryOptions({
  queryKey: ["firewall", "rules"] as const,
  queryFn: ({ signal }) =>
    callApi(listFirewallRules({ signal }), schemas.ListFirewallRulesResponse),
});

/** One rule with its provenance; under `["firewall", "rules"]` like the rule list. */
export function firewallRuleQueryOptions(ruleId: string) {
  return queryOptions({
    queryKey: ["firewall", "rules", ruleId] as const,
    queryFn: ({ signal }) =>
      callApi(getFirewallRule(ruleId, { signal }), schemas.GetFirewallRuleResponse),
    retry: false,
  });
}

export function pathQueryOptions(sourceZoneId: string, destinationZoneId: string, port: number) {
  return queryOptions({
    queryKey: ["firewall", "paths", sourceZoneId, destinationZoneId, port] as const,
    queryFn: ({ signal }) =>
      callApi(
        analyseFirewallPath({ sourceZoneId, destinationZoneId, port }, { signal }),
        schemas.AnalyseFirewallPathResponse,
      ),
    retry: false,
  });
}

/** What the proposal would do; creates nothing. */
export function previewChange(body: FirewallChangeCreate): Promise<ChangePreview> {
  return callApi(previewFirewallChange(body), schemas.PreviewFirewallChangeResponse);
}

/** Creates the FW-CHG ticket (201). */
export function proposeChange(body: FirewallChangeCreate): Promise<FirewallChange> {
  return callApi(createFirewallChange(body), schemas.CreateFirewallChangeResponse);
}

/**
 * The dry run (`{ dryRun: true }`) or the push (`{ confirm: true }`). A push needs a recent
 * step-up: `401 step_up_required` becomes a StepUpRequiredError with a vetted path.
 */
export async function pushChange(
  ticketId: string,
  body: { dryRun: true } | { confirm: true },
): Promise<PushResult> {
  const response = await pushFirewallChange(ticketId, body);
  const stepUp = parseStepUp(response.status, response.data);
  if (stepUp !== undefined) throw new StepUpRequiredError(stepUp);
  return callApi(Promise.resolve(response), schemas.PushFirewallChangeResponse);
}

export function verifyChange(ticketId: string): Promise<FirewallChange> {
  return callApi(verifyFirewallChange(ticketId), schemas.VerifyFirewallChangeResponse);
}

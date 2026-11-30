import { useQuery } from "@tanstack/react-query";
import type { NotebookKind } from "@vibesoar/contracts-ts";

import { flowsQueryOptions, type Flow } from "../flows/api";
import { capabilityQueryOptions, legacyQueryOptions } from "./api";
import { slugOf, type NotebookAddress } from "./paths";

/**
 * Which flow or connector a notebook continues (ND13), when the URL does not say. Until
 * the cut-over (NB-060) a notebook's versions may still live in the flow or connector it
 * continues, so the notebook page shows that life cycle. The candidate comes from the
 * notebook's file name (pure rules, `kindOfStem` as in `vibesoar_contracts.notebooks`)
 * and is always confirmed by the API's own mapping (`resolveLegacyNotebook`).
 */
export type Kind = (typeof NotebookKind)[keyof typeof NotebookKind];

const REQUESTS_SUFFIX = "-requests";

/** The kind a file name says (`kind_of_stem`), or `undefined`. */
export function kindOfStem(stem: string): Kind | undefined {
  if (stem === "gold") return "gold";
  if (stem.startsWith("bronze-")) {
    const rest = stem.slice("bronze-".length);
    if (rest.endsWith(REQUESTS_SUFFIX) && rest.length > REQUESTS_SUFFIX.length) {
      return "bronze_requests";
    }
    return rest === "" ? undefined : "bronze_intake";
  }
  for (const [prefix, kind] of [
    ["silver-", "silver"],
    ["decide-", "decide"],
    ["act-", "act"],
    ["enrich-", "enrich"],
  ] as const) {
    if (stem.startsWith(prefix) && stem.length > prefix.length) return kind;
  }
  return undefined;
}

/** The source a Bronze notebook's file name names. */
export function bronzeSourceOf(stem: string): string | undefined {
  const kind = kindOfStem(stem);
  if (kind === "bronze_intake") return slugOf(stem.slice("bronze-".length));
  if (kind === "bronze_requests") {
    return slugOf(stem.slice("bronze-".length, stem.length - REQUESTS_SUFFIX.length));
  }
  return undefined;
}

/** The flows whose notebook this file name would be, most likely first. */
export function flowCandidates(stem: string, id: string, flows: readonly Flow[]): string[] {
  const kind = kindOfStem(stem);
  const matches = flows.filter((flow) => {
    if (flow.notebookId === id) return true;
    if (kind === "silver")
      return flow.stage === "normalise" && `silver-${flow.sourceId ?? ""}` === stem;
    if (kind === "decide") {
      return (
        flow.decisionPoint != null && `decide-${flow.decisionPoint.replace(/_/g, "-")}` === stem
      );
    }
    if (kind === "enrich") return flow.stage === "enrich";
    return false;
  });
  return matches.map((flow) => flow.id);
}

export interface LegacyBinding {
  flow?: string;
  connector?: string;
  action?: string;
}

export interface LegacyLookup {
  binding: LegacyBinding | undefined;
  pending: boolean;
}

/**
 * The flow or connector `address` continues, asked only when `enabled` (the notebook
 * has no versions of its own yet). Every candidate is confirmed by the API's mapping.
 */
export function useLegacyLookup(address: NotebookAddress, enabled: boolean): LegacyLookup {
  const id = `${address.capability}/${address.stem}`;
  const kind = kindOfStem(address.stem);
  const source = bronzeSourceOf(address.stem);
  const flowKind = kind === "silver" || kind === "decide" || kind === "enrich";
  const flows = useQuery({ ...flowsQueryOptions, enabled: enabled && flowKind });
  const page = useQuery({
    ...capabilityQueryOptions(address.capability),
    enabled: enabled && kind === "act",
  });
  const act = page.data?.act?.find((entry) => entry.notebook?.id === id);
  const flowId =
    flows.data === undefined ? undefined : flowCandidates(address.stem, id, flows.data)[0];
  const query =
    source !== undefined
      ? { connectorId: source }
      : act !== undefined
        ? { connectorId: act.sourceId, actionId: act.actionId }
        : flowId !== undefined
          ? { flowId }
          : undefined;
  const mapping = useQuery({
    ...legacyQueryOptions(query ?? { flowId: "-" }),
    enabled: enabled && query !== undefined,
    retry: false,
  });
  if (!enabled) return { binding: undefined, pending: false };
  const waiting =
    (flowKind && flows.isPending) ||
    (kind === "act" && page.isPending) ||
    (query !== undefined && mapping.isPending);
  if (waiting) return { binding: undefined, pending: true };
  if (query === undefined || mapping.data?.notebookId !== id) {
    return { binding: undefined, pending: false };
  }
  if ("flowId" in query) return { binding: { flow: query.flowId }, pending: false };
  return {
    binding: {
      connector: query.connectorId,
      ...("actionId" in query && query.actionId !== undefined ? { action: query.actionId } : {}),
    },
    pending: false,
  };
}

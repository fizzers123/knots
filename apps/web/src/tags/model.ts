import type { schemas } from "@vibesoar/contracts-ts";

import { knownRoles } from "../home/policy";

/**
 * Tags on work items (LIVE L12), mirrored from `vibesoar_contracts.tags` and
 * `vibesoar_policy.tags`. Tags are IDs from the catalog, never free text (NFR-07).
 * The UI only hides and explains what the API refuses anyway; the API decides.
 */
export type Tag = ReturnType<typeof schemas.ListTagsResponse.parse>[number];
export type TagColor = Tag["color"];

/** System tag of canary work items, scenario runs and operator rehearsals (L9, L12). */
export const TESTING_TAG = "testing";
/** System tag of the history imported from the previous ticket system (L4). */
export const MIGRATED_HISTORY_TAG = "migrated-history";
/** `SYSTEM_TAGS`: set by KNOTS only. Nobody adds or removes them, not even an admin. */
export const SYSTEM_TAG_IDS: ReadonlySet<string> = new Set([TESTING_TAG, MIGRATED_HISTORY_TAG]);
/** `MAX_TAGS_PER_TICKET`. */
export const MAX_TAGS_PER_TICKET = 20;

/** `tag.read`: every business role. Platform admins and employees get 403. */
const TAG_READERS: ReadonlySet<string> = new Set([
  "analyst_l1",
  "analyst_l2",
  "incident_responder",
  "soc_lead",
  "approver",
  "auditor",
]);

export function mayReadTags(roles: readonly string[] | undefined): boolean {
  return knownRoles(roles ?? []).some((role) => TAG_READERS.has(role));
}

/** `tag.manage`: only `soc_lead` keeps the catalog of team tags. */
export function mayManageTags(roles: readonly string[] | undefined): boolean {
  return knownRoles(roles ?? []).includes("soc_lead");
}

export function isSystemTag(tagId: string, catalog?: readonly Tag[]): boolean {
  if (SYSTEM_TAG_IDS.has(tagId)) return true;
  return catalog?.find((tag) => tag.id === tagId)?.kind === "system";
}

/** What a chip shows for one tag ID: the catalog entry, else what is known without it. */
export interface TagView {
  id: string;
  /** The catalog label, or `undefined` when the catalog does not know the tag. */
  label: string | undefined;
  description: string;
  color: TagColor;
  system: boolean;
  active: boolean;
}

export function tagView(tagId: string, catalog: readonly Tag[] | undefined): TagView {
  const tag = catalog?.find((candidate) => candidate.id === tagId);
  const system = isSystemTag(tagId, catalog);
  return {
    id: tagId,
    label: tag?.label,
    description: tag?.description ?? "",
    color: tag?.color ?? (tagId === TESTING_TAG ? "warning" : "neutral"),
    system,
    active: tag?.active ?? true,
  };
}

/** Tags of a work item in display order: system tags first, then team tags by label. */
export function orderTags(tagIds: readonly string[], catalog: readonly Tag[] | undefined) {
  return tagIds
    .map((id) => tagView(id, catalog))
    .sort((a, b) =>
      a.system !== b.system
        ? a.system
          ? -1
          : 1
        : (a.label ?? a.id).localeCompare(b.label ?? b.id),
    );
}

/** The tags the picker offers: active team tags the work item does not carry yet. */
export function addableTags(catalog: readonly Tag[] | undefined, current: readonly string[]) {
  return (catalog ?? [])
    .filter((tag) => tag.kind === "team" && tag.active && !current.includes(tag.id))
    .sort((a, b) => a.label.localeCompare(b.label));
}

/** Team tags a list can filter by (inactive ones too: they stay on work items). */
export function filterableTags(catalog: readonly Tag[] | undefined): Tag[] {
  return (catalog ?? [])
    .filter((tag) => tag.kind === "team")
    .sort((a, b) => a.label.localeCompare(b.label));
}

export function isTestItem(tagIds: readonly string[] | undefined): boolean {
  return (tagIds ?? []).includes(TESTING_TAG);
}

/** `Slug` of the contract: the catalog ID of a new team tag. */
export const TAG_ID_RE = /^[a-z][a-z0-9_-]{1,63}$/;

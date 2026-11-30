import type { RecentItem } from "../home/recent";
import {
  entryKey,
  groupEntries,
  type SidebarEntry,
  type SidebarModel,
} from "../shell/groupSidebar";
import type { SearchHit } from "../shell/queries";

/**
 * The command palette's data (RD-010, ADR 0020 U3), pure so it can be tested without a
 * browser. Pages come from the person's own sidebar model (`groupSidebar` output), items
 * only from `GET /search`, recent items are ids the person opened in this tab. Nothing here
 * fetches, and nothing adds a page the sidebar does not have (U5).
 *
 * `#` firewall rules, `@` people, `>` pages and forms; everything without a prefix.
 */
export type Scope = "all" | "rules" | "people" | "pages";

const PREFIXES: Readonly<Record<string, Scope>> = { "#": "rules", "@": "people", ">": "pages" };

export interface ParsedQuery {
  scope: Scope;
  /** The text after the prefix, trimmed. */
  text: string;
}

/** Splits the typed text into its scope prefix and the text to look for. */
export function parseQuery(raw: string): ParsedQuery {
  const start = raw.trimStart();
  const scope = PREFIXES[start.charAt(0)];
  if (scope === undefined) return { scope: "all", text: start.trim() };
  return { scope, text: start.slice(1).trim() };
}

/** A page or form of the sidebar (or of New ▾), with the group it sits in. */
export interface PalettePage {
  /** `entryKey`: the page id, or `queue:<id>`. */
  key: string;
  entry: SidebarEntry;
  /** The sidebar group's label key, or `palette.page.new` for New ▾. */
  groupLabelKey: string;
}

/**
 * Every page of the person's sidebar, in sidebar order, then New ▾'s forms, each once.
 * Folded groups count: folding hides entries from view, not from the person.
 */
export function palettePages(model: SidebarModel): PalettePage[] {
  const seen = new Set<string>();
  const pages: PalettePage[] = [];
  const add = (entry: SidebarEntry, groupLabelKey: string) => {
    const key = entryKey(entry);
    if (seen.has(key)) return;
    seen.add(key);
    pages.push({ key, entry, groupLabelKey });
  };
  for (const group of model.groups) {
    for (const entry of groupEntries(group)) add(entry, group.labelKey);
  }
  for (const entry of model.newMenu) add(entry, "palette.page.new");
  return pages;
}

/** Case-insensitive match of `text` in any of `values`; an empty text matches all. */
export function matches(text: string, ...values: readonly string[]): boolean {
  const needle = text.toLocaleLowerCase();
  return needle === "" || values.some((value) => value.toLocaleLowerCase().includes(needle));
}

export type HitGroup = "rules" | "workItems" | "people" | "entities";

/** Where a search hit is listed: by its kind, read from the id `GET /search` returned. */
export function hitGroup(hit: SearchHit): HitGroup {
  if (hit.kind === "ticket") return "workItems";
  if (hit.id.startsWith("firewall_rule:")) return "rules";
  if (hit.id.startsWith("user:")) return "people";
  return "entities";
}

/** The groups a scope shows, in display order. */
export const HIT_GROUPS: Readonly<Record<Scope, readonly HitGroup[]>> = {
  all: ["rules", "workItems", "people", "entities"],
  rules: ["rules"],
  people: ["people"],
  pages: [],
};

/** True when the scope asks `GET /search` at all (`>` lists pages only). */
export function searchesItems(scope: Scope): boolean {
  return HIT_GROUPS[scope].length > 0;
}

/** True when the scope lists the sidebar's pages. */
export function listsPages(scope: Scope): boolean {
  return scope === "all" || scope === "pages";
}

/** The hits of one group, in the order `GET /search` returned them. */
export function hitsOf(hits: readonly SearchHit[], group: HitGroup): SearchHit[] {
  return hits.filter((hit) => hitGroup(hit) === group);
}

/** Recent items are shown only before anything is typed, without a scope. */
export function showsRecent(query: ParsedQuery, recent: readonly RecentItem[]): boolean {
  return query.scope === "all" && query.text === "" && recent.length > 0;
}

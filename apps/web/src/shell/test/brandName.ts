/**
 * KN-010: the product is called KNOTS (ADR 0010). The old product name must not be
 * visible anywhere a person reads: the built app, the catalog, the login theme, the docs.
 *
 * The old product name in any spelling: VibeSOAR, Vibe SOAR, vibe-soar, VIBESOAR, …
 */
const OLD_NAME = /vibe[\s_-]*soar/gi;

/**
 * Internal identifiers keep the code name (decision D2): lowercase `vibesoar` (Python
 * packages, `@vibesoar/*`, the database, the realm in `/realms/vibesoar/`, the theme
 * storage key) and uppercase `VIBESOAR_` (environment variables, `VIBESOAR_BACKLOG.md`).
 */
function isInternalIdentifier(text: string, match: string, index: number): boolean {
  if (match === "vibesoar") return true;
  return match === "VIBESOAR" && text[index + match.length] === "_";
}

/** Every visible use of the old name, with a little context, as `where: …context…`. */
export function visibleOldNames(where: string, text: string): string[] {
  const found: string[] = [];
  for (const match of text.matchAll(OLD_NAME)) {
    const index = match.index;
    if (isInternalIdentifier(text, match[0], index)) continue;
    const context = text.slice(Math.max(0, index - 30), index + match[0].length + 30);
    found.push(`${where}: …${context.replace(/\s+/g, " ")}…`);
  }
  return found;
}

/**
 * Catalog keys owned by feature folders outside KN-010 whose English text still says
 * the old name. The orchestrator renamed them all (integration after K2); keep the list
 * empty. Only the exact message text of a listed key would be tolerated, nowhere else.
 */
export const PENDING_FEATURE_KEYS: readonly string[] = [];

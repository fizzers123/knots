/**
 * The list a work item was opened from, so the work item page can offer Previous, Next and
 * "back to the list". The work item table remembers its caption, its URL (with filters and
 * sort) and the IDs it shows; nothing else. A per-tab convenience: kept in sessionStorage,
 * which may be missing or throw (private windows, blocked storage), then in memory only.
 */
export interface BrowseList {
  caption: string;
  /** The list's in-app path with query, for example `/queues/soc-l2?sort=sla`. */
  href: string;
  ids: readonly string[];
}

export interface BrowsePosition {
  caption: string;
  href: string;
  /** 1-based. */
  position: number;
  total: number;
  previous: string | undefined;
  next: string | undefined;
}

const KEY = "knots.browse";
const MAX_IDS = 500;
let memory: BrowseList | undefined;

/**
 * The stored `href` as an in-app path, or undefined. It is resolved against this page's
 * origin, as the browser resolves a link, and kept only when it stays on that origin and
 * its path is an ordinary absolute path: `/\evil.example`, `//evil.example`,
 * `javascript:` and `/%5Cevil.example` are refused (LR-14).
 */
export function sameOriginPath(href: string): string | undefined {
  if (!href.startsWith("/") || href.startsWith("//") || href.includes("\\")) return undefined;
  let url: URL;
  try {
    url = new URL(href, window.location.origin);
  } catch {
    return undefined;
  }
  if (url.origin !== window.location.origin || !url.pathname.startsWith("/")) return undefined;
  let decoded: string;
  try {
    decoded = decodeURIComponent(url.pathname);
  } catch {
    return undefined;
  }
  if (decoded.startsWith("//") || decoded.includes("\\")) return undefined;
  return `${url.pathname}${url.search}${url.hash}`;
}

function isBrowseList(value: unknown): value is BrowseList {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.caption === "string" &&
    typeof v.href === "string" &&
    sameOriginPath(v.href) !== undefined &&
    Array.isArray(v.ids) &&
    v.ids.every((id) => typeof id === "string")
  );
}

/** Writes to this tab's sessionStorage and says whether it could; else memory only. */
function writeSessionStorage(write: (store: Storage) => void): boolean {
  try {
    write(window.sessionStorage);
    return true;
  } catch {
    return false;
  }
}

export function rememberList(list: BrowseList): void {
  const href = sameOriginPath(list.href);
  if (href === undefined) return;
  memory = { ...list, href, ids: list.ids.slice(0, MAX_IDS) };
  writeSessionStorage((store) => store.setItem(KEY, JSON.stringify(memory)));
}

function storedInSession(): BrowseList | undefined {
  try {
    const raw = window.sessionStorage.getItem(KEY);
    if (raw === null) return undefined;
    const parsed: unknown = JSON.parse(raw);
    return isBrowseList(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

function stored(): BrowseList | undefined {
  return storedInSession() ?? memory;
}

/** Where `ticketId` sits in the remembered list; undefined when it is not in it. */
export function browsePosition(ticketId: string): BrowsePosition | undefined {
  const list = stored();
  if (list === undefined) return undefined;
  const href = sameOriginPath(list.href);
  if (href === undefined) return undefined;
  const index = list.ids.indexOf(ticketId);
  if (index === -1) return undefined;
  return {
    caption: list.caption,
    href,
    position: index + 1,
    total: list.ids.length,
    previous: list.ids[index - 1],
    next: list.ids[index + 1],
  };
}

/** For tests only. */
export function forgetList(): void {
  memory = undefined;
  writeSessionStorage((store) => store.removeItem(KEY));
}

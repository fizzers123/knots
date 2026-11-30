/**
 * Which sidebar groups the person folded or opened (RD-003). Stored per browser as
 * `knots.sidebar.groups` = {"platform": true, "portal": false}: group ids only, never a
 * queue, a work item or anything else of the person's data (NFR-07). Storage may be
 * missing or throw (private windows, blocked storage); then the choice lasts for the page.
 */
const KEY = "knots.sidebar.groups";
const GROUP_ID = /^[a-z][a-zA-Z_]{1,40}$/;

export type GroupFlags = Readonly<Record<string, boolean>>;

/** What the person chose on this page: the answer while storage is blocked. */
let memory: GroupFlags = {};

/** Writes to localStorage and says whether it could; else the choice is in memory only. */
function writeLocalStorage(write: (store: Storage) => void): boolean {
  try {
    write(window.localStorage);
    return true;
  } catch {
    return false;
  }
}

function clean(value: unknown): GroupFlags {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return {};
  return Object.fromEntries(
    Object.entries(value).filter(
      (entry): entry is [string, boolean] =>
        GROUP_ID.test(entry[0]) && typeof entry[1] === "boolean",
    ),
  );
}

export function readGroupFlags(): GroupFlags {
  let raw: string | null;
  try {
    raw = window.localStorage.getItem(KEY);
  } catch {
    return memory;
  }
  if (raw === null) return {};
  try {
    return clean(JSON.parse(raw));
  } catch {
    return {};
  }
}

export function storeGroupFlag(groupId: string, open: boolean): GroupFlags {
  const next = GROUP_ID.test(groupId) ? { ...readGroupFlags(), [groupId]: open } : readGroupFlags();
  memory = next;
  writeLocalStorage((store) => store.setItem(KEY, JSON.stringify(next)));
  return next;
}

/** For tests only. */
export function forgetGroupFlags(): void {
  memory = {};
  writeLocalStorage((store) => store.removeItem(KEY));
}

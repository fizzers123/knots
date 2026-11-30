import { useCallback, useSyncExternalStore } from "react";

/** A window id that may be remembered: lower case words, dots and dashes, at most 80. */
export const WINDOW_ID_PATTERN = /^[a-z][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)*$/;
const MAX_ID_LENGTH = 80;
const PREFIX = "knots.window.";

export interface WindowFlags {
  collapsed: boolean;
  hidden: boolean;
}

/** Encoded as a short string so a snapshot compares by value: "", "c", "h" or "ch". */
type Encoded = "" | "c" | "h" | "ch";

const memory = new Map<string, Encoded>();
const listeners = new Set<() => void>();

export function isRememberedId(id: string): boolean {
  return id.length <= MAX_ID_LENGTH && WINDOW_ID_PATTERN.test(id);
}

function encode(flags: WindowFlags): Encoded {
  return `${flags.collapsed ? "c" : ""}${flags.hidden ? "h" : ""}` as Encoded;
}

function decode(value: Encoded): WindowFlags {
  return { collapsed: value.includes("c"), hidden: value.includes("h") };
}

function parse(raw: string | null): Encoded {
  if (raw === null) return "";
  try {
    const value: unknown = JSON.parse(raw);
    if (typeof value !== "object" || value === null) return "";
    const v = value as Record<string, unknown>;
    return encode({ collapsed: v.collapsed === true, hidden: v.hidden === true });
  } catch {
    return "";
  }
}

/**
 * Storage is the source of truth whenever it works, so a cleared storage means the
 * defaults again; the in-memory copy is used only while storage throws.
 */
function read(id: string): Encoded {
  if (!isRememberedId(id)) return memory.get(id) ?? "";
  try {
    return parse(window.localStorage.getItem(PREFIX + id));
  } catch {
    return memory.get(id) ?? "";
  }
}

function write(id: string, flags: WindowFlags): void {
  const value = encode(flags);
  if (value === "") memory.delete(id);
  else memory.set(id, value);
  if (isRememberedId(id)) store(id, value, flags);
  for (const listener of listeners) listener();
}

/** Writes browser storage; while storage throws, the flags last in memory for this page only. */
function store(id: string, value: Encoded, flags: WindowFlags): void {
  try {
    if (value === "") window.localStorage.removeItem(PREFIX + id);
    else window.localStorage.setItem(PREFIX + id, JSON.stringify(flags));
  } catch {
    return;
  }
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  const onStorage = (event: StorageEvent) => {
    if (event.key === null || event.key.startsWith(PREFIX)) listener();
  };
  window.addEventListener("storage", onStorage);
  return () => {
    listeners.delete(listener);
    window.removeEventListener("storage", onStorage);
  };
}

export function readWindowFlags(id: string): WindowFlags {
  return decode(read(id));
}

export function setWindowFlags(id: string, change: Partial<WindowFlags>): void {
  write(id, { ...decode(read(id)), ...change });
}

/**
 * What a person did to a window (collapsed, hidden), remembered per window id in browser
 * storage (ADR 0020 U2). Only the window id is the key and only two flags are stored, so
 * nothing classified ever lands in storage (NFR-07). Storage may be missing or throw
 * (private windows, blocked site data): then the state lasts for this page only, and the
 * defaults (expanded, shown) apply after a reload.
 *
 * The remembered flags of one window, and a setter.
 */
export function useWindowFlags(id: string): [WindowFlags, (change: Partial<WindowFlags>) => void] {
  const value = useSyncExternalStore(
    subscribe,
    () => read(id),
    () => "" as Encoded,
  );
  const set = useCallback((change: Partial<WindowFlags>) => setWindowFlags(id, change), [id]);
  return [decode(value), set];
}

export interface HiddenWindows {
  /** The ids, among those asked for, that the person hid. */
  hidden: readonly string[];
  show: (id: string) => void;
  showAll: () => void;
}

/**
 * For "Show hidden windows" on Home (RD-012): which of `ids` are hidden, and how to bring
 * them back.
 */
export function useHiddenWindows(ids: readonly string[]): HiddenWindows {
  const key = ids.join("\n");
  const snapshot = useSyncExternalStore(
    subscribe,
    () =>
      key
        .split("\n")
        .filter((id) => id !== "" && read(id).includes("h"))
        .join("\n"),
    () => "",
  );
  const show = useCallback((id: string) => setWindowFlags(id, { hidden: false }), []);
  const showAll = useCallback(() => {
    for (const id of key.split("\n")) if (id !== "") setWindowFlags(id, { hidden: false });
  }, [key]);
  return { hidden: snapshot === "" ? [] : snapshot.split("\n"), show, showAll };
}

/** For tests only: forget the in-memory copies (storage is cleared by the test setup). */
export function forgetWindowMemory(): void {
  memory.clear();
}

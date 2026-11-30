import { useRouterState } from "@tanstack/react-router";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from "react";

import { useT } from "../i18n";
import styles from "./Shortcuts.module.css";

export type ShortcutGroup = "global" | "list" | "ticket";
export const SHORTCUT_GROUPS: readonly ShortcutGroup[] = ["global", "list", "ticket"];

export interface Shortcut {
  /** Stable id, unique among the active shortcuts. */
  id: string;
  /** The key sequence as `KeyboardEvent.key` values: `["g", "a"]`, `["j"]`, `["?"]`. */
  keys: readonly string[];
  /** Catalog key of what the shortcut does, shown in the help. */
  labelKey: string;
  group: ShortcutGroup;
  /**
   * What the key does. Left out for keys another component handles itself (`/` in the
   * search field, `Enter` on a focused link, the ticket page's keys): they are listed in
   * the help only.
   */
  run?: () => void;
}

/** How long the second key of a sequence (`g a`) is awaited. */
export const SEQUENCE_TIMEOUT_MS = 1500;

/**
 * Words that must never appear in a shortcut id: those actions need a button. Roles are
 * switched on in the activation dialog only (LV-041), never by a key.
 */
const UNSAFE =
  /approve|reject|decide|run|execute|transition|state|resolve|close|delete|role|activat|elevat/i;

/**
 * Capture phase: a sequence such as `g a` is consumed here before the page's own keys
 * (the ticket page's `a`) see its second key.
 */
const CAPTURE_PHASE = true;

export class ShortcutRegistryError extends Error {
  override name = "ShortcutRegistryError";
}

/** Throws for an id that names a decision, a run or a state change (never a key). */
export function assertSafeShortcut(shortcut: Shortcut): void {
  if (UNSAFE.test(shortcut.id)) {
    throw new ShortcutRegistryError(
      `Shortcut "${shortcut.id}" looks like a decision, run or state change; use a button`,
    );
  }
}

/** True when a key press belongs to a field or a dialog, not to the page's shortcuts. */
export function ignoresShortcuts(target: EventTarget | null): boolean {
  if (typeof document !== "undefined" && document.querySelector("[role=dialog]") !== null) {
    return true;
  }
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  if (["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName)) return true;
  return target.closest("[role=dialog], [role=listbox], [role=menu]") !== null;
}

/**
 * The ticket page handles its own keys (`src/ticket/`, WP1); the help lists them while a
 * work item is open. Labels live in the shell catalog.
 */
export const TICKET_PAGE_SHORTCUTS: readonly Shortcut[] = [
  { id: "ticket-tabs", keys: ["1–8"], labelKey: "shell.shortcuts.ticket.tabs", group: "ticket" },
  {
    id: "ticket-comment",
    keys: ["c"],
    labelKey: "shell.shortcuts.ticket.comment",
    group: "ticket",
  },
  { id: "ticket-assign", keys: ["a"], labelKey: "shell.shortcuts.ticket.assign", group: "ticket" },
];

const TICKET_PATH = /^\/tickets\/[^/]+\/?$/;

interface Registry {
  register: (token: string, shortcuts: readonly Shortcut[]) => void;
  unregister: (token: string) => void;
  openHelp: () => void;
}

const ShortcutContext = createContext<Registry | null>(null);

/** Registers `shortcuts` while the calling component is mounted. Pass a memoised array. */
export function useShortcuts(shortcuts: readonly Shortcut[]): void {
  const registry = useContext(ShortcutContext);
  const token = useId();
  useEffect(() => {
    if (registry === null) return undefined;
    registry.register(token, shortcuts);
    return () => registry.unregister(token);
  }, [registry, token, shortcuts]);
}

/** Opens the help overlay (for a "Keyboard shortcuts" button). */
export function useOpenShortcutHelp(): () => void {
  const registry = useContext(ShortcutContext);
  return useCallback(() => registry?.openHelp(), [registry]);
}

/** The shortcut a completed key sequence selects, if any. */
export function matchShortcut(
  shortcuts: readonly Shortcut[],
  sequence: readonly string[],
): Shortcut | undefined {
  return shortcuts.find(
    (shortcut) =>
      shortcut.run !== undefined &&
      shortcut.keys.length === sequence.length &&
      shortcut.keys.every((key, index) => key === sequence[index]),
  );
}

/** True when `key` starts a longer sequence of an active shortcut (`g` of `g a`). */
export function startsSequence(shortcuts: readonly Shortcut[], key: string): boolean {
  return shortcuts.some(
    (shortcut) =>
      shortcut.run !== undefined && shortcut.keys.length > 1 && shortcut.keys[0] === key,
  );
}

/**
 * Keyboard shortcuts (UX WP3): one registry for the whole app and the help overlay that
 * lists the active ones. Features register their keys with `useShortcuts` while they are
 * mounted; the provider owns the single keydown listener, so two features never fight over
 * a key and every active key appears in the help (`?`).
 *
 * Rules (docs/history/knots/KNOTS_PROGRESS.md, UX plan):
 * - Keys are ignored while focus is in a field (input, textarea, select, contenteditable)
 *   or a dialog is open, and whenever Ctrl, Alt or Meta is held.
 * - Approve, run and state changes are NEVER bound to a key. A shortcut moves focus,
 *   navigates or opens something; anything that changes a work item stays a button with
 *   its own confirmation. `assertSafeShortcut` rejects ids that look otherwise.
 * - Sequences such as `g a` wait at most `SEQUENCE_TIMEOUT_MS` for the second key.
 */
export function ShortcutProvider({ children }: { children: ReactNode }) {
  const [entries, setEntries] = useState<ReadonlyMap<string, readonly Shortcut[]>>(new Map());
  const [helpOpen, setHelpOpen] = useState(false);
  const active = useMemo(() => [...entries.values()].flat(), [entries]);
  const activeRef = useRef(active);
  useEffect(() => {
    activeRef.current = active;
  }, [active]);
  const pending = useRef<{ key: string; at: number } | null>(null);

  const registry = useMemo<Registry>(
    () => ({
      register: (token, shortcuts) => {
        shortcuts.forEach(assertSafeShortcut);
        setEntries((current) => new Map(current).set(token, shortcuts));
      },
      unregister: (token) =>
        setEntries((current) => {
          const next = new Map(current);
          next.delete(token);
          return next;
        }),
      openHelp: () => setHelpOpen(true),
    }),
    [],
  );

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) {
        pending.current = null;
        return;
      }
      if (ignoresShortcuts(event.target)) {
        pending.current = null;
        return;
      }
      const key = event.key;
      const shortcuts = activeRef.current;
      const previous = pending.current;
      pending.current = null;
      if (previous !== null && Date.now() - previous.at <= SEQUENCE_TIMEOUT_MS) {
        const match = matchShortcut(shortcuts, [previous.key, key]);
        if (match !== undefined) {
          event.preventDefault();
          event.stopPropagation();
          match.run?.();
          return;
        }
      }
      if (key === "?") {
        event.preventDefault();
        setHelpOpen(true);
        return;
      }
      if (startsSequence(shortcuts, key)) {
        event.preventDefault();
        pending.current = { key, at: Date.now() };
        return;
      }
      const single = matchShortcut(shortcuts, [key]);
      if (single !== undefined) {
        event.preventDefault();
        single.run?.();
      }
    };
    document.addEventListener("keydown", onKeyDown, CAPTURE_PHASE);
    return () => document.removeEventListener("keydown", onKeyDown, CAPTURE_PHASE);
  }, []);

  return (
    <ShortcutContext.Provider value={registry}>
      {children}
      {helpOpen && <ShortcutHelp shortcuts={active} onClose={() => setHelpOpen(false)} />}
    </ShortcutContext.Provider>
  );
}

function Keys({ keys }: { keys: readonly string[] }) {
  const t = useT();
  return (
    <span className={styles.keys}>
      {keys.map((key, index) => (
        <span key={`${key}-${index}`}>
          {index > 0 && <span className={styles.then}>{t("shell.shortcuts.then")}</span>}
          <kbd className={styles.kbd}>{key}</kbd>
        </span>
      ))}
    </span>
  );
}

/**
 * The help overlay: a modal dialog listing every active shortcut by group. The close
 * button is its only control, so Tab keeps focus in the dialog on it.
 */
export function ShortcutHelp({
  shortcuts,
  onClose,
}: {
  shortcuts: readonly Shortcut[];
  onClose: () => void;
}) {
  const t = useT();
  const titleId = useId();
  const closeRef = useRef<HTMLButtonElement>(null);
  const pathname = useRouterState({ select: (state) => state.location.pathname });
  const opener = useRef<Element | null>(null);

  useEffect(() => {
    opener.current = document.activeElement;
    closeRef.current?.focus();
    return () => {
      const previous = opener.current;
      if (previous instanceof HTMLElement && previous.isConnected) previous.focus();
    };
  }, []);

  const listed = [
    { id: "help", keys: ["?"], labelKey: "shell.shortcuts.help", group: "global" } as Shortcut,
    ...shortcuts,
    ...(TICKET_PATH.test(pathname) ? TICKET_PAGE_SHORTCUTS : []),
  ];

  const onKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      onClose();
    } else if (event.key === "Tab") {
      event.preventDefault();
      closeRef.current?.focus();
    }
  };

  return (
    <div className={styles.backdrop} onClick={onClose}>
      <div
        className={styles.dialog}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onKeyDown={onKeyDown}
        onClick={(event) => event.stopPropagation()}
      >
        <div className={styles.header}>
          <h2 id={titleId} className={styles.title}>
            {t("shell.shortcuts.title")}
          </h2>
          <button ref={closeRef} type="button" className={styles.close} onClick={onClose}>
            {t("shell.shortcuts.close")}
          </button>
        </div>
        {SHORTCUT_GROUPS.map((group) => {
          const items = listed.filter((shortcut) => shortcut.group === group);
          if (items.length === 0) return null;
          const groupId = `${titleId}-${group}`;
          return (
            <section key={group} aria-labelledby={groupId} className={styles.group}>
              <h3 id={groupId} className={styles.groupTitle}>
                {t(`shell.shortcuts.group.${group}`)}
              </h3>
              <dl className={styles.list}>
                {items.map((shortcut) => (
                  <div key={shortcut.id} className={styles.item}>
                    <dt>
                      <Keys keys={shortcut.keys} />
                    </dt>
                    <dd>{t(shortcut.labelKey)}</dd>
                  </div>
                ))}
              </dl>
            </section>
          );
        })}
        <p className={styles.note}>{t("shell.shortcuts.note")}</p>
      </div>
    </div>
  );
}

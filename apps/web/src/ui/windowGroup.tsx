import { createContext, useContext, useState, type ReactNode } from "react";

export interface WindowGroupStore {
  subscribe: (listener: () => void) => () => void;
  active: () => string | null;
  maximized: () => string | null;
  activate: (key: string) => void;
  setMaximized: (key: string | null) => void;
  /** A window leaves the page: it stops being active or open over the page. */
  release: (key: string) => void;
}

/**
 * Which window is active (solid green title bar) and which one is open over the page. One of
 * each per page (ADR 0020 U1, U2): the window that holds focus or was clicked last is
 * active; opening a window over the page restores any other one. Without a <WindowGroup>
 * every window on the page shares one default group, so pages need no provider; a group
 * of its own is for an isolated surface (a test, a modal palette).
 */
export function createWindowGroup(): WindowGroupStore {
  let active: string | null = null;
  let maximized: string | null = null;
  const listeners = new Set<() => void>();
  const emit = () => {
    for (const listener of listeners) listener();
  };
  return {
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    active: () => active,
    maximized: () => maximized,
    activate(key) {
      if (active === key) return;
      active = key;
      emit();
    },
    setMaximized(key) {
      if (maximized === key) return;
      maximized = key;
      emit();
    },
    release(key) {
      let changed = false;
      if (active === key) {
        active = null;
        changed = true;
      }
      if (maximized === key) {
        maximized = null;
        changed = true;
      }
      if (changed) emit();
    },
  };
}

const defaultGroup = createWindowGroup();
const WindowGroupContext = createContext<WindowGroupStore>(defaultGroup);

export function useWindowGroup(): WindowGroupStore {
  return useContext(WindowGroupContext);
}

export interface WindowGroupProps {
  children: ReactNode;
}

/** An isolated set of windows with its own active window. Optional. */
export function WindowGroup({ children }: WindowGroupProps) {
  const [store] = useState(() => createWindowGroup());
  return <WindowGroupContext.Provider value={store}>{children}</WindowGroupContext.Provider>;
}

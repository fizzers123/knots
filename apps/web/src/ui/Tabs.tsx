import { useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";

import { useT } from "../i18n";
import { visuallyHidden } from "../styles/classes";
import styles from "./Tabs.module.css";

export interface TabItem {
  /** Stable id: part of the DOM ids and what `onSelect` receives. */
  id: string;
  /** Already translated. */
  label: string;
  /** A count shown in a small box ("Endpoint 1"), said as "1 item". */
  count?: number;
  /** A mark after the label, e.g. a status dot with a visually hidden word. */
  mark?: ReactNode;
  /** aria-keyshortcuts of the tab, e.g. "1". */
  keyShortcuts?: string;
  panel: ReactNode;
}

export interface TabsProps {
  /** The tab list's accessible name. */
  label: string;
  tabs: readonly TabItem[];
  /** Controlled selection; leave out to let the tabs keep their own. */
  selected?: string;
  defaultSelected?: string;
  onSelect?: (id: string) => void;
  /** Sit flush with the edges of a window's well (the tab strip on the face colour). */
  inWindow?: boolean;
  /** A prefix for the DOM ids; a generated one by default. */
  idPrefix?: string;
}

/**
 * Classic raised tabs (WAI-ARIA tabs). Arrow keys, Home and End move between tabs and
 * select (selection follows focus); Tab moves into the panel. The tab strip scrolls inside
 * its window instead of cutting tabs off. Every panel stays mounted (hidden when not
 * selected), so a panel keeps its state when the person switches back.
 */
export function Tabs({
  label,
  tabs,
  selected,
  defaultSelected,
  onSelect,
  inWindow = false,
  idPrefix,
}: TabsProps) {
  const t = useT();
  const generated = useId();
  const prefix = idPrefix ?? generated;
  const [own, setOwn] = useState(defaultSelected ?? tabs[0]?.id);
  const wanted = selected ?? own;
  const current = tabs.some((tab) => tab.id === wanted) ? wanted : tabs[0]?.id;
  const refs = useRef(new Map<string, HTMLButtonElement>());

  const select = (id: string, focus: boolean) => {
    setOwn(id);
    onSelect?.(id);
    if (focus) refs.current.get(id)?.focus();
  };

  const onKeyDown = (event: KeyboardEvent<HTMLButtonElement>) => {
    const ids = tabs.map((tab) => tab.id);
    const index = current === undefined ? 0 : ids.indexOf(current);
    const last = ids.length - 1;
    const target =
      event.key === "ArrowRight"
        ? index === last
          ? 0
          : index + 1
        : event.key === "ArrowLeft"
          ? index === 0
            ? last
            : index - 1
          : event.key === "Home"
            ? 0
            : event.key === "End"
              ? last
              : undefined;
    const id = target === undefined ? undefined : ids[target];
    if (id === undefined) return;
    event.preventDefault();
    select(id, true);
  };

  const tabId = (id: string) => `${prefix}-tab-${id}`;
  const panelId = (id: string) => `${prefix}-panel-${id}`;

  return (
    <div className={inWindow ? `${styles.tabs} ${styles.inWindow}` : styles.tabs}>
      <div className={styles.list} role="tablist" aria-label={label}>
        {tabs.map((tab) => {
          const isSelected = tab.id === current;
          return (
            <button
              key={tab.id}
              ref={(el) => {
                if (el === null) refs.current.delete(tab.id);
                else refs.current.set(tab.id, el);
              }}
              type="button"
              role="tab"
              id={tabId(tab.id)}
              aria-selected={isSelected}
              aria-controls={panelId(tab.id)}
              aria-keyshortcuts={tab.keyShortcuts}
              tabIndex={isSelected ? 0 : -1}
              className={styles.tab}
              onClick={() => select(tab.id, false)}
              onKeyDown={onKeyDown}
            >
              {tab.label}
              {tab.count === undefined ? null : (
                <>
                  {" "}
                  <span className={styles.count} aria-hidden="true">
                    {tab.count}
                  </span>
                  <span className={visuallyHidden}>{t("ui.tabs.count", { count: tab.count })}</span>
                </>
              )}
              {tab.mark}
            </button>
          );
        })}
      </div>
      {tabs.map((tab) => (
        <div
          key={tab.id}
          role="tabpanel"
          id={panelId(tab.id)}
          aria-labelledby={tabId(tab.id)}
          tabIndex={0}
          hidden={tab.id !== current}
          className={styles.panel}
        >
          {tab.panel}
        </div>
      ))}
    </div>
  );
}

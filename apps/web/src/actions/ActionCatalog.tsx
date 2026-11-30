import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useRef, useState, type KeyboardEvent } from "react";

import { useT } from "../i18n";
import styles from "./Actions.module.css";
import { needsApproval } from "./policy";
import { connectorsQueryOptions, type ActionDefinition, type Capability } from "./queries";
import { FourEyesBadge, RiskBadge } from "./RiskBadge";

/** Display order of the capability groups. */
export const CAPABILITIES: readonly Capability[] = [
  "detection",
  "orchestration",
  "firewall_policy",
  "identity",
  "ueba",
  "sandbox",
  "ticketing",
];

export interface ActionCatalogProps {
  actions: readonly ActionDefinition[];
  titleId: string;
  onSelect: (action: ActionDefinition) => void;
}

/**
 * The whole action catalog behind "All actions…": searchable, grouped by capability,
 * keyboard friendly (Enter in the search opens the first match, arrow keys move between
 * actions). Choosing an action never runs it; the caller opens the runner.
 */
export function ActionCatalog({ actions, titleId, onSelect }: ActionCatalogProps) {
  const t = useT();
  const baseId = useId();
  const connectors = useQuery(connectorsQueryOptions);
  const [query, setQuery] = useState("");
  const listRef = useRef<HTMLDivElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);

  useEffect(function focusSearchOnOpen() {
    searchRef.current?.focus();
  }, []);

  const product = (action: ActionDefinition): string =>
    action.connectorId === null || action.connectorId === undefined
      ? t(`capability.simple.${action.capability}`)
      : (connectors.data?.find((c) => c.id === action.connectorId)?.product ?? action.connectorId);

  const needle = query.trim().toLowerCase();
  const matches = actions
    .filter((action) => {
      if (needle === "") return true;
      const haystack = [
        action.title,
        action.id,
        product(action),
        t(`actions.capability.${action.capability}`),
      ]
        .join(" ")
        .toLowerCase();
      return needle.split(/\s+/).every((word) => haystack.includes(word));
    })
    .sort((a, b) => a.title.localeCompare(b.title));
  const groups = CAPABILITIES.map((capability) => ({
    capability,
    actions: matches.filter((action) => action.capability === capability),
  })).filter((group) => group.actions.length > 0);
  const ordered = groups.flatMap((group) => group.actions);

  function options(): HTMLButtonElement[] {
    return [...(listRef.current?.querySelectorAll<HTMLButtonElement>("button") ?? [])];
  }

  function onSearchKey(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key === "Enter") {
      event.preventDefault();
      const first = ordered[0];
      if (first !== undefined) onSelect(first);
    } else if (event.key === "ArrowDown") {
      event.preventDefault();
      options()[0]?.focus();
    }
  }

  function onListKey(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    const all = options();
    const index = all.findIndex((button) => button === document.activeElement);
    if (index === -1) return;
    event.preventDefault();
    const next = event.key === "ArrowDown" ? index + 1 : index - 1;
    all[Math.max(0, Math.min(all.length - 1, next))]?.focus();
  }

  const searchId = `${baseId}-search`;
  const hintId = `${baseId}-hint`;
  return (
    <div className={styles.catalog}>
      <h2 id={titleId} className={styles.sheetTitle}>
        {t("actions.catalog.title")}
      </h2>
      <p className={styles.muted}>{t("actions.catalog.intro")}</p>
      <div className={styles.field}>
        <label htmlFor={searchId} className={styles.label}>
          {t("actions.catalog.search")}
        </label>
        <input
          id={searchId}
          ref={searchRef}
          type="search"
          className={styles.input}
          value={query}
          autoComplete="off"
          aria-describedby={hintId}
          onKeyDown={onSearchKey}
          onChange={(event) => setQuery(event.target.value)}
        />
        <p id={hintId} className={styles.hint}>
          {t("actions.catalog.searchHint")}
        </p>
      </div>
      <p role="status" className={styles.muted}>
        {ordered.length === 0
          ? t("actions.catalog.empty")
          : t("actions.catalog.count", { count: ordered.length })}
      </p>
      <div ref={listRef} onKeyDown={onListKey} className={styles.catalogGroups}>
        {groups.map((group) => {
          const groupId = `${baseId}-${group.capability}`;
          return (
            <section key={group.capability} aria-labelledby={groupId}>
              <h3 id={groupId} className={styles.groupTitle}>
                {t(`actions.capability.${group.capability}`)}
              </h3>
              <ul className={styles.catalogList}>
                {group.actions.map((action) => (
                  <li key={action.id}>
                    <button
                      type="button"
                      className={styles.catalogItem}
                      onClick={() => onSelect(action)}
                    >
                      <span className={styles.actionTitle}>{action.title}</span>
                      <RiskBadge riskClass={action.riskClass} />
                      {needsApproval(action, 0) ? <FourEyesBadge /> : null}
                      <span className={styles.product}>{product(action)}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          );
        })}
      </div>
    </div>
  );
}

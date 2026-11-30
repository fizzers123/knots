import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { EntityKind } from "@vibesoar/contracts-ts";
import {
  useEffect,
  useId,
  useRef,
  useState,
  type FocusEvent,
  type FormEvent,
  type KeyboardEvent,
} from "react";

import { useT, type Translate } from "../i18n";
import { visuallyHidden } from "../styles/classes";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import styles from "./GlobalSearch.module.css";
import { routePaths } from "./paths";
import {
  SEARCH_MAX_LENGTH,
  SEARCH_MIN_LENGTH,
  searchQueryOptions,
  type SearchHit,
} from "./queries";

export const SEARCH_DEBOUNCE_MS = 200;

/**
 * `value` once it has stopped changing for `delayMs`. A timer runs only while the value
 * differs from the debounced one and is cleared on change and unmount, so an idle search
 * field leaves no timer behind (a late one would fire after a test's teardown).
 */
export function useDebounced<T>(value: T, delayMs: number): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    if (Object.is(value, debounced)) return undefined;
    const timer = window.setTimeout(() => setDebounced(value), delayMs);
    return () => window.clearTimeout(timer);
  }, [value, debounced, delayMs]);
  return debounced;
}

function isEditable(target: EventTarget | null): boolean {
  return (
    target instanceof HTMLElement &&
    (target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName))
  );
}

const ENTITY_KINDS: readonly string[] = Object.values(EntityKind);

export function entityKindLabel(id: string, t: Translate): string {
  const kind = id.split(":", 1)[0] ?? "";
  return t(ENTITY_KINDS.includes(kind) ? `entityKind.${kind}` : "entityKind.unknown");
}

/**
 * Global search across tickets and entities (`search` operation). WAI-ARIA combobox
 * with a grouped listbox: ArrowUp/ArrowDown move, Enter opens, Escape closes then
 * clears, "/" or Ctrl+K focuses the field from anywhere.
 */
export function GlobalSearch() {
  const t = useT();
  const navigate = useNavigate();
  const baseId = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1);

  const trimmed = query.trim();
  const debounced = useDebounced(trimmed, SEARCH_DEBOUNCE_MS);
  const enabled = debounced.length >= SEARCH_MIN_LENGTH;
  const settled = debounced === trimmed;
  const result = useQuery({ ...searchQueryOptions(debounced), enabled });

  const hits: SearchHit[] = enabled && settled ? (result.data ?? []) : [];
  const tickets = hits.filter((hit) => hit.kind === "ticket");
  const entities = hits.filter((hit) => hit.kind === "entity");
  const options = [...tickets, ...entities];
  const activeIndex = active < options.length ? active : -1;

  const searching =
    trimmed.length >= SEARCH_MIN_LENGTH && (!settled || (enabled && result.isPending));
  const failed = settled && enabled && result.isError;
  const empty = settled && enabled && result.isSuccess && options.length === 0;
  const popupOpen = open && trimmed.length >= SEARCH_MIN_LENGTH;
  const listboxShown = popupOpen && options.length > 0;

  const listboxId = `${baseId}-listbox`;
  const optionId = (index: number) => `${baseId}-option-${index}`;

  useEffect(() => {
    const focusFieldOnSlashOrCtrlK = (event: globalThis.KeyboardEvent) => {
      const slash = event.key === "/" && !event.ctrlKey && !event.metaKey && !event.altKey;
      const ctrlOrCmdK = (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k";
      if ((slash && !isEditable(event.target)) || ctrlOrCmdK) {
        event.preventDefault();
        inputRef.current?.focus();
        inputRef.current?.select();
      }
    };
    document.addEventListener("keydown", focusFieldOnSlashOrCtrlK);
    return () => document.removeEventListener("keydown", focusFieldOnSlashOrCtrlK);
  }, []);

  useEffect(() => {
    if (listboxShown && activeIndex >= 0) {
      document.getElementById(optionId(activeIndex))?.scrollIntoView?.({ block: "nearest" });
    }
  });

  const choose = (hit: SearchHit) => {
    setQuery("");
    setOpen(false);
    setActive(-1);
    if (hit.kind === "ticket") {
      void navigate({ to: routePaths.ticket, params: { ticketId: hit.id } });
    } else {
      void navigate({ to: routePaths.entity, params: { entityId: hit.id } });
    }
  };

  const onKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    switch (event.key) {
      case "ArrowDown":
        event.preventDefault();
        setOpen(true);
        if (options.length > 0) setActive((activeIndex + 1) % options.length);
        break;
      case "ArrowUp":
        event.preventDefault();
        setOpen(true);
        if (options.length > 0) setActive(activeIndex <= 0 ? options.length - 1 : activeIndex - 1);
        break;
      case "Escape":
        event.preventDefault();
        if (popupOpen) {
          setOpen(false);
          setActive(-1);
        } else {
          setQuery("");
        }
        break;
      default:
        break;
    }
  };

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const hit = listboxShown ? options[activeIndex >= 0 ? activeIndex : 0] : undefined;
    if (hit !== undefined) choose(hit);
  };

  const onBlur = (event: FocusEvent<HTMLFormElement>) => {
    if (!event.currentTarget.contains(event.relatedTarget)) {
      setOpen(false);
      setActive(-1);
    }
  };

  let announcement = "";
  if (searching) announcement = t("shell.search.searching");
  else if (failed) announcement = t("shell.search.error");
  else if (empty) announcement = t("shell.search.empty", { query: debounced });
  else if (options.length > 0) announcement = t("shell.search.count", { count: options.length });

  const renderGroup = (key: string, label: string, list: SearchHit[], offset: number) =>
    list.length === 0 ? null : (
      <div role="group" aria-labelledby={`${baseId}-${key}`} className={styles.group}>
        <div id={`${baseId}-${key}`} role="presentation" className={styles.groupLabel}>
          {label}
        </div>
        {list.map((hit, i) => {
          const index = offset + i;
          return (
            <div
              key={`${hit.kind}:${hit.id}`}
              id={optionId(index)}
              role="option"
              aria-selected={index === activeIndex}
              className={styles.option}
              onMouseDown={(event) => event.preventDefault()}
              onMouseMove={() => setActive(index)}
              onClick={() => choose(hit)}
            >
              <span className={styles.optionTitle}>
                {isMasked(hit, "title") ? <CidPlaceholder /> : hit.title}
              </span>
              <span className={styles.optionMeta}>
                {hit.kind === "entity" && (
                  <span className={styles.kind}>{entityKindLabel(hit.id, t)}</span>
                )}
                <span className={styles.optionId}>{hit.id}</span>
                {hit.subtitle != null && hit.subtitle !== "" && <span>{hit.subtitle}</span>}
              </span>
            </div>
          );
        })}
      </div>
    );

  return (
    <form
      role="search"
      aria-label={t("shell.search.label")}
      className={styles.search}
      onSubmit={onSubmit}
      onBlur={onBlur}
    >
      <label htmlFor={`${baseId}-input`} className={visuallyHidden}>
        {t("shell.search.label")}
      </label>
      <svg className={styles.icon} viewBox="0 0 20 20" aria-hidden="true" focusable="false">
        <circle cx="8.5" cy="8.5" r="5.5" fill="none" stroke="currentColor" strokeWidth="2" />
        <path d="M13 13l4.5 4.5" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      </svg>
      <input
        ref={inputRef}
        id={`${baseId}-input`}
        className={styles.input}
        type="text"
        role="combobox"
        autoComplete="off"
        spellCheck={false}
        enterKeyHint="search"
        maxLength={SEARCH_MAX_LENGTH}
        placeholder={t("shell.search.placeholder")}
        aria-autocomplete="list"
        aria-expanded={listboxShown}
        aria-controls={listboxShown ? listboxId : undefined}
        aria-activedescendant={listboxShown && activeIndex >= 0 ? optionId(activeIndex) : undefined}
        aria-describedby={`${baseId}-hint`}
        aria-keyshortcuts="/ Control+K"
        value={query}
        onChange={(event) => {
          setQuery(event.target.value);
          setActive(-1);
          setOpen(true);
        }}
        onFocus={() => setOpen(true)}
        onKeyDown={onKeyDown}
      />
      <kbd className={styles.key} aria-hidden="true">
        {t("shell.palette.key")}
      </kbd>
      <span id={`${baseId}-hint`} className={visuallyHidden}>
        {t("shell.search.hint", { min: SEARCH_MIN_LENGTH })}
      </span>
      {popupOpen && (
        <div className={styles.popup}>
          {listboxShown && (
            <div
              id={listboxId}
              role="listbox"
              aria-label={t("shell.search.results")}
              className={styles.listbox}
            >
              {renderGroup("tickets", t("shell.search.groupTickets"), tickets, 0)}
              {renderGroup("entities", t("shell.search.groupEntities"), entities, tickets.length)}
            </div>
          )}
          {!listboxShown && announcement !== "" && (
            <p className={failed ? styles.error : styles.status}>{announcement}</p>
          )}
        </div>
      )}
      <div role="status" className={visuallyHidden}>
        {popupOpen ? announcement : ""}
      </div>
    </form>
  );
}

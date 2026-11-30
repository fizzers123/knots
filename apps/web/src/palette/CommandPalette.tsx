import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import {
  useEffect,
  useId,
  useRef,
  useState,
  type KeyboardEvent,
  type MouseEvent,
  type ReactNode,
} from "react";

import { useOpenEntity, useOpenPeek } from "../entities";
import { meQueryOptions } from "../home/queries";
import { personalQueueKey } from "../home/menu";
import { useRecentlyOpened, type RecentItem } from "../home/recent";
import { useT, type Translate } from "../i18n";
import { entityKindLabel, SEARCH_DEBOUNCE_MS, useDebounced } from "../shell/GlobalSearch";
import { entryPath, type SidebarEntry } from "../shell/groupSidebar";
import { useNavigation } from "../shell/navigation";
import { isPaletteKey, type PaletteSlotProps } from "../shell/palette";
import { routePaths } from "../shell/paths";
import {
  SEARCH_MAX_LENGTH,
  SEARCH_MIN_LENGTH,
  searchQueryOptions,
  type SearchHit,
} from "../shell/queries";
import { mono, visuallyHidden } from "../styles/classes";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import { Window, WindowGroup } from "../ui";
import {
  HIT_GROUPS,
  hitsOf,
  listsPages,
  matches,
  palettePages,
  parseQuery,
  searchesItems,
  showsRecent,
  type PalettePage,
} from "./model";
import styles from "./Palette.module.css";

type PaletteOption =
  | { type: "recent"; key: string; item: RecentItem }
  | { type: "hit"; key: string; hit: SearchHit }
  | { type: "page"; key: string; page: PalettePage };

interface Section {
  id: string;
  labelKey: string;
  options: PaletteOption[];
}

const FOCUSABLE = "input:not(:disabled), button:not(:disabled), a[href]";

/** Deny by default: until `GET /me` answers, the palette knows no page. */
const NO_ROLES: readonly string[] = [];

function entryLabel(entry: SidebarEntry, t: Translate): string {
  if (entry.kind === "queue") {
    const key = personalQueueKey(entry.queue);
    return key === undefined ? entry.queue.name : t(key);
  }
  return t(entry.labelKey, entry.labelParams);
}

function recentLabel(item: RecentItem, t: Translate): string {
  return item.kind === "rule" ? t("palette.rule", { number: item.id }) : item.id;
}

function recentKind(item: RecentItem, t: Translate): string {
  if (item.kind === "ticket") return t("palette.kind.workItem");
  if (item.kind === "rule") return t("palette.kind.rule");
  return entityKindLabel(item.id, t);
}

function Key({ children }: { children: ReactNode }) {
  return <kbd className={styles.key}>{children}</kbd>;
}

/**
 * The command palette (RD-010, ADR 0020 U3): a modal dialog with one WAI-ARIA combobox and a
 * grouped listbox. Ctrl K / ⌘K or the top bar's "Search or jump to" open it (the shell's
 * slot, src/shell/palette.tsx).
 *
 * - Pages and forms are the person's own sidebar (`useNavigation(...).model`), never more.
 * - Work items, firewall rules, people and other entities come only from `GET /search`,
 *   which filters and masks; the palette shows the id, title and subtitle it returned and
 *   nothing else (no extra call per hit). A title the hit's `maskedFields` names is the
 *   placeholder (AN-083), never the value sent.
 * - Recently opened: ids only, in memory (src/home/recent.ts).
 * - `#` rules, `@` people, `>` pages and forms.
 * - ↑ ↓ move, Enter opens, Shift+Enter opens a work item in the side peek (an entity in the
 *   drawer), Escape closes. It never approves, runs or changes anything.
 *
 * Escape closes the palette alone: a drawer or a window under it stays as it was. Ctrl K
 * again keeps the palette open and selects what was typed.
 */
export function CommandPalette({ onClose }: PaletteSlotProps) {
  const t = useT();
  const navigate = useNavigate();
  const openPeek = useOpenPeek();
  const openEntity = useOpenEntity();
  const baseId = useId();
  const dialogRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const [raw, setRaw] = useState("");
  const [active, setActive] = useState(0);

  const me = useQuery(meQueryOptions);
  const roles = me.data?.user.roles ?? NO_ROLES;
  const groupIds = me.data?.user.groupIds;
  const { model } = useNavigation({ roles, groupIds });
  const recent = useRecentlyOpened();

  const query = parseQuery(raw);
  const debounced = useDebounced(query.text, SEARCH_DEBOUNCE_MS);
  const settled = debounced === query.text;
  const wantsSearch = searchesItems(query.scope) && query.text.length >= SEARCH_MIN_LENGTH;
  const enabled = searchesItems(query.scope) && debounced.length >= SEARCH_MIN_LENGTH;
  const result = useQuery({ ...searchQueryOptions(debounced), enabled });
  const hits: SearchHit[] = wantsSearch && settled && enabled ? (result.data ?? []) : [];

  const sections: Section[] = [];
  if (showsRecent(query, recent)) {
    sections.push({
      id: "recent",
      labelKey: "palette.group.recent",
      options: recent.map((item) => ({
        type: "recent",
        key: `recent:${item.kind}:${item.id}`,
        item,
      })),
    });
  }
  for (const group of HIT_GROUPS[query.scope]) {
    sections.push({
      id: group,
      labelKey: `palette.group.${group}`,
      options: hitsOf(hits, group).map((hit) => ({
        type: "hit",
        key: `${hit.kind}:${hit.id}`,
        hit,
      })),
    });
  }
  if (listsPages(query.scope)) {
    sections.push({
      id: "pages",
      labelKey: "palette.group.pages",
      options: palettePages(model)
        .filter((page) => matches(query.text, entryLabel(page.entry, t), t(page.groupLabelKey)))
        .map((page) => ({ type: "page", key: `page:${page.key}`, page })),
    });
  }
  const shown = sections.filter((section) => section.options.length > 0);
  const options = shown.flatMap((section) => section.options);
  const activeIndex = options.length === 0 ? -1 : Math.min(active, options.length - 1);

  const searching = wantsSearch && (!settled || result.isPending);
  const failed = wantsSearch && settled && result.isError;
  const tooShort =
    searchesItems(query.scope) && query.text.length > 0 && query.text.length < SEARCH_MIN_LENGTH;

  let status = "";
  if (searching) status = t("palette.status.searching");
  else if (failed) status = t("palette.status.error");
  else if (tooShort && options.length === 0) {
    status = t("palette.status.type", { min: SEARCH_MIN_LENGTH });
  } else if (query.text !== "" && options.length === 0) {
    status = t("palette.status.empty", { query: query.text });
  } else if (query.text !== "") status = t("palette.status.count", { count: options.length });

  const listboxId = `${baseId}-listbox`;
  const hintId = `${baseId}-hint`;
  const optionId = (index: number) => `${baseId}-option-${String(index)}`;

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  useEffect(() => {
    if (activeIndex >= 0) {
      document.getElementById(optionId(activeIndex))?.scrollIntoView?.({ block: "nearest" });
    }
  });

  /** Opens the option. The palette closes first, so focus returns before the page moves. */
  const choose = (option: PaletteOption, peek: boolean) => {
    onClose();
    if (option.type === "page") {
      void navigate({ to: entryPath(option.page.entry) });
      return;
    }
    const { kind, id } = option.type === "hit" ? option.hit : option.item;
    if (kind === "ticket") {
      if (peek) openPeek(id);
      else void navigate({ to: routePaths.ticket, params: { ticketId: id } });
    } else if (kind === "rule") {
      void navigate({ to: routePaths.rule, params: { ruleNumber: id } });
    } else if (peek) {
      openEntity(id);
    } else {
      void navigate({ to: routePaths.entity, params: { entityId: id } });
    }
  };

  const move = (step: number) => {
    if (options.length === 0) return;
    setActive((activeIndex + step + options.length) % options.length);
  };

  const onInputKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    switch (event.key) {
      case "ArrowDown":
        event.preventDefault();
        move(1);
        break;
      case "ArrowUp":
        event.preventDefault();
        move(-1);
        break;
      case "Home":
      case "End":
        if (!event.ctrlKey) break;
        event.preventDefault();
        if (options.length > 0) setActive(event.key === "Home" ? 0 : options.length - 1);
        break;
      case "Enter": {
        event.preventDefault();
        const option = options[activeIndex];
        if (option !== undefined) choose(option, event.shiftKey);
        break;
      }
      default:
        break;
    }
  };

  const onDialogKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      onClose();
      return;
    }
    if (isPaletteKey(event.nativeEvent)) {
      event.preventDefault();
      event.stopPropagation();
      inputRef.current?.focus();
      inputRef.current?.select();
      return;
    }
    if (event.key !== "Tab" || dialogRef.current === null) return;
    const focusable = [...dialogRef.current.querySelectorAll<HTMLElement>(FOCUSABLE)];
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (first === undefined || last === undefined) return;
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  };

  const onBackdropMouseDown = (event: MouseEvent<HTMLDivElement>) => {
    if (event.target === event.currentTarget) onClose();
  };

  const optionContent = (option: PaletteOption): { title: ReactNode; meta: ReactNode } => {
    if (option.type === "page") {
      return {
        title: entryLabel(option.page.entry, t),
        meta: <span>{t(option.page.groupLabelKey)}</span>,
      };
    }
    if (option.type === "recent") {
      return {
        title: recentLabel(option.item, t),
        meta: <span>{recentKind(option.item, t)}</span>,
      };
    }
    const { hit } = option;
    return {
      title: isMasked(hit, "title") ? <CidPlaceholder /> : hit.title,
      meta: (
        <>
          <span>
            {hit.kind === "ticket" ? t("palette.kind.workItem") : entityKindLabel(hit.id, t)}
          </span>
          <span className={mono}>{hit.id}</span>
          {hit.subtitle != null && hit.subtitle !== "" ? <span>{hit.subtitle}</span> : null}
        </>
      ),
    };
  };

  let offset = 0;
  const listbox =
    options.length === 0 ? null : (
      <div
        id={listboxId}
        role="listbox"
        aria-label={t("shell.search.results")}
        className={styles.listbox}
      >
        {shown.map((section) => {
          const start = offset;
          offset += section.options.length;
          const labelId = `${baseId}-group-${section.id}`;
          return (
            <div key={section.id} role="group" aria-labelledby={labelId} className={styles.group}>
              <div id={labelId} role="presentation" className={styles.groupLabel}>
                {t(section.labelKey)}
              </div>
              {section.options.map((option, i) => {
                const index = start + i;
                const { title, meta } = optionContent(option);
                const selected = index === activeIndex;
                return (
                  <div
                    key={option.key}
                    id={optionId(index)}
                    role="option"
                    aria-selected={selected}
                    className={styles.option}
                    onMouseDown={(event) => event.preventDefault()}
                    onMouseMove={() => setActive(index)}
                    onClick={(event) => choose(option, event.shiftKey)}
                  >
                    <span className={styles.optionText}>
                      <span className={styles.optionTitle}>{title}</span>
                      <span className={styles.optionMeta}>{meta}</span>
                    </span>
                    {selected ? (
                      <kbd className={styles.key} aria-hidden="true">
                        {t("palette.keys.enter")}
                      </kbd>
                    ) : null}
                  </div>
                );
              })}
            </div>
          );
        })}
      </div>
    );

  return (
    <div className={styles.backdrop} onMouseDown={onBackdropMouseDown}>
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-label={t("palette.title")}
        className={styles.dialog}
        onKeyDown={onDialogKeyDown}
      >
        <WindowGroup>
          <Window
            id="palette"
            title={t("palette.title")}
            icon="list"
            controls={[]}
            initiallyActive
            flush
          >
            <form
              role="search"
              aria-label={t("shell.search.label")}
              className={styles.search}
              onSubmit={(event) => event.preventDefault()}
            >
              <div className={styles.field}>
                <input
                  ref={inputRef}
                  className={styles.input}
                  type="text"
                  role="combobox"
                  autoComplete="off"
                  spellCheck={false}
                  enterKeyHint="go"
                  maxLength={SEARCH_MAX_LENGTH + 1}
                  aria-label={t("shell.search.label")}
                  placeholder={t("shell.palette.placeholder")}
                  aria-autocomplete="list"
                  aria-expanded={options.length > 0}
                  aria-controls={options.length > 0 ? listboxId : undefined}
                  aria-activedescendant={activeIndex >= 0 ? optionId(activeIndex) : undefined}
                  aria-describedby={hintId}
                  value={raw}
                  onChange={(event) => {
                    setRaw(event.target.value);
                    setActive(0);
                  }}
                  onKeyDown={onInputKeyDown}
                />
                <button
                  type="button"
                  className={styles.close}
                  aria-label={t("palette.close")}
                  aria-keyshortcuts="Escape"
                  onClick={onClose}
                >
                  {t("palette.keys.esc")}
                </button>
              </div>
              <div className={styles.scopes}>
                <span className={styles.scopeKeys} aria-hidden="true">
                  <Key>#</Key> {t("palette.scope.rules")} <Key>@</Key> {t("palette.scope.people")}{" "}
                  <Key>&gt;</Key> {t("palette.scope.pages")}
                </span>
                <span className={styles.scopeNow}>{t(`palette.scope.current.${query.scope}`)}</span>
                <span id={hintId} className={visuallyHidden}>
                  {t("palette.scope.hint", { min: SEARCH_MIN_LENGTH })}
                </span>
              </div>
            </form>
            <div className={styles.results}>
              {listbox}
              {options.length === 0 && status !== "" ? (
                <p className={failed ? styles.error : styles.status}>{status}</p>
              ) : null}
              {options.length > 0 && failed ? <p className={styles.error}>{status}</p> : null}
            </div>
            <div role="status" className={visuallyHidden}>
              {status}
            </div>
            <div className={styles.footer}>
              <p className={styles.keys} aria-hidden="true">
                <Key>{t("palette.keys.up")}</Key>
                <Key>{t("palette.keys.down")}</Key> {t("palette.keys.move")}{" "}
                <Key>{t("palette.keys.enter")}</Key> {t("palette.keys.open")}{" "}
                <Key>{t("palette.keys.shiftEnter")}</Key> {t("palette.keys.peek")}
              </p>
              <p className={styles.safe}>{t("palette.safe")}</p>
            </div>
          </Window>
        </WindowGroup>
      </div>
    </div>
  );
}

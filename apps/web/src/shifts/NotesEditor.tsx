import { useQuery } from "@tanstack/react-query";
import { useId, useRef, useState, type KeyboardEvent } from "react";

import { MarkdownHtml, previewQueryOptions } from "../activity";
import { useT } from "../i18n";
import { bevelButton, bevelSunken } from "../styles/classes";
import styles from "./Shifts.module.css";

type Tab = "write" | "preview";
const TABS: readonly Tab[] = ["write", "preview"];
export const NOTES_MAX_LENGTH = 20_000;

export interface NotesEditorProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  /** Id of an error message, linked to the field. */
  errorId?: string | undefined;
}

/**
 * Markdown notes with Write and Preview tabs (WAI-ARIA tabs). The preview is the
 * server's rendering (`previewMarkdown`), sanitized again by `MarkdownHtml`, exactly as
 * the activity composer does it; the web app never renders markdown itself (NFR-11).
 */
export function NotesEditor({ label, value, onChange, errorId }: NotesEditorProps) {
  const t = useT();
  const baseId = useId();
  const [tab, setTab] = useState<Tab>("write");
  const tabRefs = useRef<Partial<Record<Tab, HTMLButtonElement | null>>>({});
  const trimmed = value.trim();
  const tooLong = value.length > NOTES_MAX_LENGTH;
  const preview = useQuery({
    ...previewQueryOptions(value, null),
    enabled: tab === "preview" && trimmed !== "" && !tooLong,
  });
  const tabId = (name: Tab) => `${baseId}-tab-${name}`;
  const panelId = (name: Tab) => `${baseId}-panel-${name}`;
  const hintId = `${baseId}-hint`;

  const select = (name: Tab, focus: boolean) => {
    setTab(name);
    if (focus) tabRefs.current[name]?.focus();
  };
  const onTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>) => {
    const index = TABS.indexOf(tab);
    let next: Tab | undefined;
    if (event.key === "ArrowRight") next = TABS[(index + 1) % TABS.length];
    if (event.key === "ArrowLeft") next = TABS[(index - 1 + TABS.length) % TABS.length];
    if (event.key === "Home") next = TABS[0];
    if (event.key === "End") next = TABS[TABS.length - 1];
    if (next !== undefined) {
      event.preventDefault();
      select(next, true);
    }
  };

  return (
    <div className={styles.editor}>
      <div className={styles.editorHeader}>
        <span className={styles.label} id={`${baseId}-label`}>
          {label}
        </span>
        <div role="tablist" aria-labelledby={`${baseId}-label`} className={styles.tabs}>
          {TABS.map((name) => (
            <button
              key={name}
              ref={(node) => {
                tabRefs.current[name] = node;
              }}
              type="button"
              role="tab"
              id={tabId(name)}
              aria-selected={tab === name}
              aria-controls={panelId(name)}
              tabIndex={tab === name ? 0 : -1}
              className={`${bevelButton} ${styles.tab}`}
              onClick={() => select(name, false)}
              onKeyDown={onTabKeyDown}
            >
              {t(`shifts.notes.${name}`)}
            </button>
          ))}
        </div>
      </div>
      <div
        role="tabpanel"
        id={panelId("write")}
        aria-labelledby={tabId("write")}
        hidden={tab !== "write"}
      >
        <textarea
          id={`${baseId}-text`}
          aria-labelledby={`${baseId}-label`}
          className={`${bevelSunken} ${styles.input} ${styles.textarea}`}
          rows={6}
          value={value}
          placeholder={t("shifts.notes.placeholder")}
          aria-describedby={[hintId, errorId].filter(Boolean).join(" ")}
          aria-invalid={errorId !== undefined || tooLong || undefined}
          onChange={(event) => onChange(event.target.value)}
        />
      </div>
      <div
        role="tabpanel"
        id={panelId("preview")}
        aria-labelledby={tabId("preview")}
        hidden={tab !== "preview"}
        tabIndex={0}
        className={`${bevelSunken} ${styles.preview}`}
        aria-busy={preview.isFetching || undefined}
      >
        {tab === "preview" &&
          (trimmed === "" ? (
            <p className={styles.muted}>{t("shifts.notes.previewEmpty")}</p>
          ) : tooLong ? (
            <p className={styles.muted}>{t("shifts.notes.tooLong", { max: NOTES_MAX_LENGTH })}</p>
          ) : preview.isError ? (
            <p className={styles.muted}>{t("shifts.notes.previewError")}</p>
          ) : preview.data === undefined ? (
            <p className={styles.muted}>{t("common.loading")}</p>
          ) : (
            <MarkdownHtml html={preview.data.html} fallbackText={value} />
          ))}
      </div>
      <p id={hintId} className={styles.hint}>
        {tooLong ? t("shifts.notes.tooLong", { max: NOTES_MAX_LENGTH }) : t("shifts.notes.hint")}
      </p>
    </div>
  );
}

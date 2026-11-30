import { useQuery } from "@tanstack/react-query";
import { useRef, useState, type KeyboardEvent } from "react";

import { MarkdownHtml, previewQueryOptions } from "../activity";
import { useT } from "../i18n";
import { bevelButton, bevelSunken } from "../styles/classes";
import styles from "./Create.module.css";
import { DESCRIPTION_MAX } from "./form";

type Tab = "write" | "preview";
const TABS: readonly Tab[] = ["write", "preview"];

export interface DescriptionFieldProps {
  id: string;
  value: string;
  onChange: (value: string) => void;
  /** Id of the error message, when there is one. */
  errorId?: string;
}

/**
 * Markdown description with Write and Preview tabs (WAI-ARIA tabs), as in the activity
 * composer. The preview is the server's rendering (`previewMarkdown`), sanitized again
 * by MarkdownHtml. It is a field inside the creation form, not a form of its own.
 */
export function DescriptionField({ id, value, onChange, errorId }: DescriptionFieldProps) {
  const t = useT();
  const [tab, setTab] = useState<Tab>("write");
  const tabRefs = useRef<Partial<Record<Tab, HTMLButtonElement | null>>>({});
  const trimmed = value.trim();
  const preview = useQuery({
    ...previewQueryOptions(value, null),
    enabled: tab === "preview" && trimmed !== "" && value.length <= DESCRIPTION_MAX,
  });

  const tabId = (name: Tab) => `${id}-tab-${name}`;
  const panelId = (name: Tab) => `${id}-panel-${name}`;
  const hintId = `${id}-hint`;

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
    <div className={styles.field}>
      <div className={styles.labelRow}>
        <label htmlFor={id} className={styles.label}>
          {t("create.form.descriptionLabel")}
        </label>
        <div role="tablist" aria-label={t("create.form.tabs")} className={styles.tabs}>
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
              {t(`create.form.${name}`)}
            </button>
          ))}
        </div>
      </div>
      <p id={hintId} className={styles.hint}>
        {t("create.form.descriptionHint")}
      </p>
      <div
        role="tabpanel"
        id={panelId("write")}
        aria-labelledby={tabId("write")}
        hidden={tab !== "write"}
      >
        <textarea
          id={id}
          className={`${bevelSunken} ${styles.textarea}`}
          value={value}
          rows={8}
          aria-describedby={[hintId, errorId].filter(Boolean).join(" ")}
          aria-invalid={errorId === undefined ? undefined : true}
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
            <p className={styles.hint}>{t("create.form.previewEmpty")}</p>
          ) : preview.isError ? (
            <p className={styles.hint}>{t("create.form.previewError")}</p>
          ) : preview.data === undefined ? (
            <p className={styles.hint}>{t("create.form.previewLoading")}</p>
          ) : (
            <MarkdownHtml html={preview.data.html} fallbackText={value} />
          ))}
      </div>
    </div>
  );
}

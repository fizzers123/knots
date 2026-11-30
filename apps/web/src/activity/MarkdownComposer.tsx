import { useQuery } from "@tanstack/react-query";
import type { AttachmentUpload } from "@vibesoar/contracts-ts";
import {
  useCallback,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
} from "react";

import { useT } from "../i18n";
import { visuallyHidden } from "../styles/classes";
import { MARKDOWN_MAX_LENGTH, previewQueryOptions } from "./api";
import { removeReferences, unknownReferences } from "./attachments";
import { ComposerAttachments } from "./ComposerAttachments";
import { applyFormat, FORMATS, type Format, type TextEdit } from "./format";
import styles from "./MarkdownComposer.module.css";
import { MarkdownHtml } from "./MarkdownHtml";
import { useAttachments } from "./useAttachments";

type Tab = "write" | "preview";
const TABS: readonly Tab[] = ["write", "preview"];

const FORMAT_ICONS: Readonly<Record<Format, string>> = {
  bold: "M7 5h6a3.5 3.5 0 0 1 0 7H7zm0 7h7a3.5 3.5 0 0 1 0 7H7z",
  italic: "M10 5h8M6 19h8M14 5l-4 14",
  code: "M9 8l-4 4 4 4M15 8l4 4-4 4",
  link: "M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1",
  list: "M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01",
  taskList: "M4 6l1.5 1.5L8 5M4 13l1.5 1.5L8 12M11 6h9M11 13h9M11 19h9",
  quote: "M6 9h4v4H7v3M14 9h4v4h-3v3",
};

export interface MarkdownComposerProps {
  /** Resolves references in the preview as seen from this ticket. */
  ticketId: string | null;
  /**
   * Saves the text and its files (base64, already checked). Resolve to clear the composer,
   * reject to keep it and show an error.
   */
  onSubmit: (textMd: string, attachments: AttachmentUpload[]) => Promise<unknown>;
  /** Maps a rejected submit to a catalog message key; a generic message by default. */
  errorMessageKey?: (error: unknown) => string;
  /** Accessible name of the text field. */
  label?: string;
  submitLabel?: string;
}

/**
 * Markdown composer: Write and Preview tabs (WAI-ARIA tabs), a formatting toolbar
 * (WAI-ARIA toolbar with roving tabindex) and Ctrl+Enter (Cmd+Enter) to send.
 * The preview is the server's rendering (`previewMarkdown`), sanitized again.
 * Screenshots and files (ADR 0023 A1): Ctrl+V (Cmd+V) in the field, drag and drop onto
 * the composer, or "Attach files"; checked before sending and sent with the comment. A
 * pasted or dropped image goes on its own line at the cursor.
 */
export function MarkdownComposer({
  ticketId,
  onSubmit,
  errorMessageKey,
  label,
  submitLabel,
}: MarkdownComposerProps) {
  const t = useT();
  const baseId = useId();
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const tabRefs = useRef<Partial<Record<Tab, HTMLButtonElement | null>>>({});
  const toolRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const [text, setText] = useState("");
  const [tab, setTab] = useState<Tab>("write");
  const [activeTool, setActiveTool] = useState(0);
  const [pendingSelection, setPendingSelection] = useState<TextEdit | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState("");
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const textForCallbacksAfterAwait = useRef(text);
  useLayoutEffect(() => {
    textForCallbacksAfterAwait.current = text;
  }, [text]);

  const insertOnItsOwnLineAtTheCursor = useCallback((markdown: string) => {
    const field = textareaRef.current;
    const current = textForCallbacksAfterAwait.current;
    const start = Math.min(field?.selectionStart ?? current.length, current.length);
    const end = Math.min(field?.selectionEnd ?? start, current.length);
    const before = current.slice(0, start);
    const after = current.slice(end);
    const lead = before === "" || before.endsWith("\n") ? "" : "\n";
    const trail = after === "" || after.startsWith("\n") ? "" : "\n";
    const inserted = `${lead}${markdown}${trail}`;
    const caret = start + inserted.length;
    const value = `${before}${inserted}${after}`;
    textForCallbacksAfterAwait.current = value;
    setText(value);
    setPendingSelection({ value, selectionStart: caret, selectionEnd: caret });
  }, []);
  const onRemoved = useCallback((fileName: string) => {
    const value = removeReferences(textForCallbacksAfterAwait.current, fileName);
    textForCallbacksAfterAwait.current = value;
    setText(value);
  }, []);
  const attachments = useAttachments({ insertText: insertOnItsOwnLineAtTheCursor, onRemoved });

  const trimmed = text.trim();
  const tooLong = text.length > MARKDOWN_MAX_LENGTH;
  const canSend = trimmed !== "" && !tooLong && !submitting && !attachments.checking;
  const preview = useQuery({
    ...previewQueryOptions(text, ticketId),
    enabled: tab === "preview" && trimmed !== "" && !tooLong,
  });

  const tabId = (name: Tab) => `${baseId}-tab-${name}`;
  const panelId = (name: Tab) => `${baseId}-panel-${name}`;
  const hintId = `${baseId}-hint`;
  const errorId = `${baseId}-error`;

  useLayoutEffect(
    function restoreTheSelectionAfterAToolbarEditReRendered() {
      const field = textareaRef.current;
      if (pendingSelection === null || field === null) return;
      field.focus();
      field.setSelectionRange(pendingSelection.selectionStart, pendingSelection.selectionEnd);
      setPendingSelection(null);
    },
    [pendingSelection],
  );

  const format = (name: Format) => {
    const field = textareaRef.current;
    if (field === null) return;
    const edit = applyFormat(name, {
      value: text,
      selectionStart: field.selectionStart,
      selectionEnd: field.selectionEnd,
    });
    setText(edit.value);
    setPendingSelection(edit);
  };

  const submit = async () => {
    if (!canSend) return;
    const unknown = unknownReferences(text, new Set(attachments.files.map((f) => f.fileName)));
    if (unknown.length > 0) {
      setError(t("activity.attachments.referenceUnknown", { name: unknown[0] ?? "" }));
      return;
    }
    setSubmitting(true);
    setError(null);
    setStatus("");
    try {
      const total = attachments.files.length;
      if (total > 0) setProgress({ done: 0, total });
      const uploads = await attachments.encode((done) => setProgress({ done, total }));
      await onSubmit(text, uploads);
      attachments.clear();
      setText("");
      setTab("write");
      setStatus(
        total > 0
          ? t("activity.composer.sentWithFiles", { count: total })
          : t("activity.composer.sent"),
      );
    } catch (caught: unknown) {
      setError(t(errorMessageKey?.(caught) ?? "activity.composer.error"));
    } finally {
      setSubmitting(false);
      setProgress(null);
    }
  };

  const onFormSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    void submit();
  };

  const onFormKeyDown = (event: KeyboardEvent<HTMLFormElement>) => {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      void submit();
    }
  };

  const onTextKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (!(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey) return;
    const key = event.key.toLowerCase();
    if (key === "b" || key === "i") {
      event.preventDefault();
      format(key === "b" ? "bold" : "italic");
    }
  };

  const selectTab = (name: Tab, focus: boolean) => {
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
      selectTab(next, true);
    }
  };

  const onToolKeyDown = (event: KeyboardEvent<HTMLButtonElement>) => {
    const last = FORMATS.length - 1;
    let next: number | undefined;
    if (event.key === "ArrowRight") next = activeTool === last ? 0 : activeTool + 1;
    if (event.key === "ArrowLeft") next = activeTool === 0 ? last : activeTool - 1;
    if (event.key === "Home") next = 0;
    if (event.key === "End") next = last;
    if (next !== undefined) {
      event.preventDefault();
      setActiveTool(next);
      toolRefs.current[next]?.focus();
    }
  };

  const describedBy = [hintId, error === null && !tooLong ? null : errorId]
    .filter(Boolean)
    .join(" ");

  return (
    <form
      className={styles.composer}
      onSubmit={onFormSubmit}
      onKeyDown={onFormKeyDown}
      aria-label={label ?? t("activity.composer.label")}
      data-dragging={attachments.dragging || undefined}
      {...attachments.dropHandlers}
    >
      <div className={styles.header}>
        <div role="tablist" aria-label={t("activity.composer.tabs")} className={styles.tabs}>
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
              className={styles.tab}
              onClick={() => selectTab(name, false)}
              onKeyDown={onTabKeyDown}
            >
              {t(`activity.composer.${name}`)}
            </button>
          ))}
        </div>
        {tab === "write" && (
          <div
            role="toolbar"
            aria-label={t("activity.composer.toolbar")}
            className={styles.toolbar}
          >
            {FORMATS.map((name, index) => (
              <button
                key={name}
                ref={(node) => {
                  toolRefs.current[index] = node;
                }}
                type="button"
                className={styles.tool}
                tabIndex={index === activeTool ? 0 : -1}
                aria-label={t(`activity.composer.format.${name}`)}
                title={t(`activity.composer.format.${name}`)}
                onClick={() => {
                  setActiveTool(index);
                  format(name);
                }}
                onKeyDown={onToolKeyDown}
              >
                <svg
                  viewBox="0 0 24 24"
                  aria-hidden="true"
                  focusable="false"
                  className={styles.icon}
                >
                  <path d={FORMAT_ICONS[name]} />
                </svg>
              </button>
            ))}
          </div>
        )}
      </div>

      <div
        role="tabpanel"
        id={panelId("write")}
        aria-labelledby={tabId("write")}
        hidden={tab !== "write"}
        className={styles.panel}
      >
        <label htmlFor={`${baseId}-text`} className={visuallyHidden}>
          {label ?? t("activity.composer.label")}
        </label>
        <textarea
          ref={textareaRef}
          id={`${baseId}-text`}
          className={styles.textarea}
          value={text}
          rows={4}
          placeholder={t("activity.composer.placeholder")}
          aria-describedby={describedBy}
          aria-invalid={tooLong || undefined}
          onChange={(event) => setText(event.target.value)}
          onKeyDown={onTextKeyDown}
          onPaste={attachments.onPaste}
        />
      </div>
      <div
        role="tabpanel"
        id={panelId("preview")}
        aria-labelledby={tabId("preview")}
        hidden={tab !== "preview"}
        tabIndex={0}
        className={`${styles.panel} ${styles.preview}`}
        aria-busy={preview.isFetching || undefined}
      >
        {tab === "preview" &&
          (trimmed === "" ? (
            <p className={styles.muted}>{t("activity.composer.previewEmpty")}</p>
          ) : preview.isError ? (
            <p className={styles.muted}>{t("activity.composer.previewError")}</p>
          ) : preview.data === undefined ? (
            <p className={styles.muted}>{t("activity.composer.previewLoading")}</p>
          ) : (
            <MarkdownHtml html={preview.data.html} fallbackText={text} />
          ))}
      </div>

      <div className={styles.files}>
        <ComposerAttachments state={attachments} disabled={submitting} liveRegion={false} />
      </div>

      <div className={styles.footer}>
        <p id={hintId} className={styles.hint}>
          {t("activity.composer.hint")}
        </p>
        {progress !== null && (
          <span className={styles.progress}>
            <progress
              value={progress.done}
              max={progress.total}
              aria-label={t("activity.composer.preparing", progress)}
            />
            <span className={styles.hint}>
              {progress.done < progress.total
                ? t("activity.composer.preparing", progress)
                : t("activity.composer.uploading")}
            </span>
          </span>
        )}
        <button type="submit" className={styles.send} disabled={!canSend}>
          {submitting
            ? t("activity.composer.sending")
            : (submitLabel ?? t("activity.composer.send"))}
        </button>
      </div>
      {(error !== null || tooLong) && (
        <p id={errorId} role="alert" className={styles.error}>
          {tooLong ? t("activity.composer.tooLong", { max: MARKDOWN_MAX_LENGTH }) : error}
        </p>
      )}
      <p role="status" className={visuallyHidden}>
        {attachments.announcement === "" ? status : `${status} ${attachments.announcement}`.trim()}
      </p>
    </form>
  );
}

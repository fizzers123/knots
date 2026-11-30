import { useNavigate } from "@tanstack/react-router";
import { useMemo, type MouseEvent } from "react";

import { useT } from "../i18n";
import type { StoredAttachment } from "./api";
import styles from "./Markdown.module.css";
import { APP_PATH_RE, sanitizeHtml } from "./sanitize";

export interface MarkdownHtmlProps {
  /** `ActivityEntry.html` or a `previewMarkdown` result. */
  html: string;
  /** Shown as plain text when `html` is empty (an entry rendered before VS-014). */
  fallbackText?: string;
  className?: string | undefined;
  /**
   * The ticket the HTML belongs to: only then are images kept, and only this ticket's
   * attachments (ADR 0023 A8).
   */
  ticketId?: string | undefined;
  /** The comment's files: an inline image without alt text gets its file name. */
  attachments?: readonly StoredAttachment[] | undefined;
}

/**
 * Shows server-rendered markdown HTML after a second sanitizer pass (DOMPurify). This
 * is the only place in the feature that assigns HTML; everything else renders text.
 *
 * In-app reference links route without a page load; modified clicks keep the browser's
 * behaviour (new tab, new window). The click handler only delegates clicks on the links
 * inside, which are focusable and keyboard operable themselves.
 */
export function MarkdownHtml({
  html,
  fallbackText = "",
  className,
  ticketId,
  attachments,
}: MarkdownHtmlProps) {
  const t = useT();
  const navigate = useNavigate();
  const taskDone = t("activity.markdown.taskDone");
  const taskOpen = t("activity.markdown.taskOpen");
  const imageFallbackAlt = t("activity.attachments.imageAlt");
  const clean = useMemo(
    () =>
      html === ""
        ? ""
        : sanitizeHtml(html, {
            taskDone,
            taskOpen,
            ticketId,
            imageFallbackAlt,
            attachmentNames: new Map((attachments ?? []).map((file) => [file.id, file.fileName])),
          }),
    [html, taskDone, taskOpen, ticketId, imageFallbackAlt, attachments],
  );
  const classes = [styles.markdown, className].filter(Boolean).join(" ");

  const routeInAppLinksWithoutAPageLoad = (event: MouseEvent<HTMLDivElement>) => {
    if (event.defaultPrevented || event.button !== 0) return;
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const target = event.target instanceof Element ? event.target.closest("a") : null;
    const href = target?.getAttribute("href");
    if (href == null || !APP_PATH_RE.test(href)) return;
    event.preventDefault();
    void navigate({ to: href });
  };

  if (clean === "") {
    return <div className={`${classes} ${styles.plain}`}>{fallbackText}</div>;
  }
  return (
    <div
      className={classes}
      onClick={routeInAppLinksWithoutAPageLoad}
      dangerouslySetInnerHTML={{ __html: clean }}
    />
  );
}

import { useId, useState } from "react";

import { useLocale, useT } from "../i18n";
import { visuallyHidden } from "../styles/classes";
import { Button, buttonClassName } from "../ui";
import { ACCEPT, formatBytes } from "./attachments";
import styles from "./Attachments.module.css";
import { FileIcon } from "./FileIcon";
import { useRefusalText, type AttachmentsState, type PendingAttachment } from "./useAttachments";

export interface ComposerAttachmentsProps {
  state: AttachmentsState;
  disabled?: boolean;
  /**
   * False when the host announces `state.announcement` in its own live region (the
   * composer has one already; two status regions would compete).
   */
  liveRegion?: boolean;
}

/** The page's CSP may not allow `blob:` images; the file icon stands in then. */
function Thumbnail({ file }: { file: PendingAttachment }) {
  const [blockedByCsp, setBlockedByCsp] = useState(false);
  if (file.previewUrl === undefined || blockedByCsp) return <FileIcon kind={file.kind} />;
  return (
    <img
      className={styles.thumb}
      src={file.previewUrl}
      alt=""
      onError={() => setBlockedByCsp(true)}
    />
  );
}

/**
 * The files of a comment before it is sent (ADR 0023 A1): the "Attach files" button for
 * the keyboard and screen readers, one chip per file (thumbnail, name, size, remove), the
 * refused files with the reason, and a live region that announces both.
 *
 * The native file input is the control (keyboard, screen readers, the picker); its label
 * is drawn as a raised button. The input is cleared after each pick, so the same file may
 * be picked again after a remove.
 */
export function ComposerAttachments({
  state,
  disabled = false,
  liveRegion = true,
}: ComposerAttachmentsProps) {
  const t = useT();
  const locale = useLocale();
  const refusalText = useRefusalText();
  const baseId = useId();
  const limitsId = `${baseId}-limits`;
  const inputId = `${baseId}-input`;

  return (
    <div className={styles.composerFiles}>
      <div className={styles.attachRow}>
        <label
          htmlFor={inputId}
          className={buttonClassName("default", "small", styles.attach)}
          data-disabled={disabled || undefined}
        >
          <input
            id={inputId}
            type="file"
            multiple
            accept={ACCEPT}
            className={visuallyHidden}
            disabled={disabled}
            aria-describedby={limitsId}
            onChange={(event) => {
              const picked = [...(event.target.files ?? [])];
              event.target.value = "";
              void state.add(picked, "pick");
            }}
          />
          <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false" className={styles.icon}>
            <path d="M21 11.5l-8.6 8.6a5 5 0 0 1-7.1-7.1l8.6-8.6a3.3 3.3 0 0 1 4.7 4.7l-8.6 8.6a1.7 1.7 0 0 1-2.4-2.4l8-8" />
          </svg>
          {t("activity.attachments.attach")}
        </label>
        <span id={limitsId} className={styles.limits}>
          {t("activity.attachments.limits")}
        </span>
        {state.checking && (
          <span className={styles.limits}>{t("activity.attachments.checking")}</span>
        )}
      </div>

      {state.files.length > 0 && (
        <ul className={styles.chips} aria-label={t("activity.attachments.list")}>
          {state.files.map((file) => (
            <li key={file.key} className={styles.chip}>
              <Thumbnail file={file} />
              <span className={styles.chipText}>
                <span className={styles.name}>{file.fileName}</span>
                <span className={styles.meta}>{formatBytes(file.size, locale)}</span>
              </span>
              <button
                type="button"
                className={styles.remove}
                disabled={disabled}
                aria-label={t("activity.attachments.remove", { name: file.fileName })}
                title={t("activity.attachments.remove", { name: file.fileName })}
                onClick={() => state.remove(file.key)}
              >
                <svg
                  viewBox="0 0 24 24"
                  aria-hidden="true"
                  focusable="false"
                  className={styles.icon}
                >
                  <path d="M6 6l12 12M18 6L6 18" />
                </svg>
              </button>
            </li>
          ))}
        </ul>
      )}

      {state.refused.length > 0 && (
        <div className={styles.refused}>
          <ul className={styles.refusedList}>
            {state.refused.map((item, index) => (
              <li key={index}>{refusalText(item)}</li>
            ))}
          </ul>
          <Button size="small" onClick={state.dismissRefusals}>
            {t("activity.attachments.dismiss")}
          </Button>
        </div>
      )}

      {state.dragging && (
        <p className={styles.dropHint} aria-hidden="true">
          {t("activity.attachments.dropHint")}
        </p>
      )}

      {liveRegion && (
        <p role="status" className={visuallyHidden}>
          {state.announcement}
        </p>
      )}
    </div>
  );
}

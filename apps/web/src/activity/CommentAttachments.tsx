import { useState } from "react";

import { useLocale, useT } from "../i18n";
import { mono, visuallyHidden } from "../styles/classes";
import { buttonClassName, Chip } from "../ui";
import type { StoredAttachment } from "./api";
import { attachmentUrl, formatBytes, shortHash } from "./attachments";
import styles from "./Attachments.module.css";
import { FileIcon } from "./FileIcon";

export interface CommentAttachmentsProps {
  ticketId: string;
  attachments: readonly StoredAttachment[];
  /** The comment's sanitized HTML, to leave out the images it shows inline. */
  html?: string;
}

function ScanState({ file, ticketId }: { file: StoredAttachment; ticketId: string }) {
  const t = useT();
  switch (file.scanStatus) {
    case "clean":
      return (
        <a
          href={attachmentUrl(ticketId, file.id)}
          download={file.fileName}
          className={buttonClassName("default", "small")}
          aria-label={t("activity.attachments.downloadNamed", { name: file.fileName })}
        >
          {t("activity.attachments.download")}
        </a>
      );
    case "infected":
      return (
        <span className={styles.blocked}>
          <Chip tone="danger">{t("activity.attachments.blocked")}</Chip>
          {file.scannerSignature != null && (
            <span className={`${mono} ${styles.meta}`}>
              {t("activity.attachments.signature", { signature: file.scannerSignature })}
            </span>
          )}
        </span>
      );
    case "failed":
      return <Chip tone="warning">{t("activity.attachments.scanFailed")}</Chip>;
    default:
      return <Chip tone="info">{t("activity.attachments.scanning")}</Chip>;
  }
}

/**
 * False without clipboard permission or a secure context: the caller then shows the full
 * hash to select instead.
 */
async function writtenToClipboard(text: string): Promise<boolean> {
  const clipboard: Clipboard | undefined =
    typeof navigator === "undefined" ? undefined : navigator.clipboard;
  if (clipboard === undefined || typeof clipboard.writeText !== "function") return false;
  try {
    await clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

function HashCopy({
  file,
  onCopied,
}: {
  file: StoredAttachment;
  onCopied: (text: string) => void;
}) {
  const t = useT();
  const [showFull, setShowFull] = useState(false);
  const copy = async () => {
    if (await writtenToClipboard(file.sha256)) {
      onCopied(t("activity.attachments.hashCopied", { name: file.fileName }));
      return;
    }
    setShowFull(true);
    onCopied(t("activity.attachments.hashSelect"));
  };
  return (
    <span className={styles.hash}>
      <span className={styles.meta}>{t("activity.attachments.sha256")}</span>
      <code className={`${mono} ${styles.hashValue}`} title={file.sha256}>
        {showFull ? file.sha256 : shortHash(file.sha256)}
      </code>
      <button
        type="button"
        className={styles.copy}
        aria-label={t("activity.attachments.copyHash", { name: file.fileName })}
        title={t("activity.attachments.copyHash", { name: file.fileName })}
        onClick={() => void copy()}
      >
        <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false" className={styles.icon}>
          <path d="M9 9h11v11H9zM5 15H4V4h11v1" />
        </svg>
      </button>
    </span>
  );
}

/**
 * A comment's stored files in the feed (ADR 0023 A5 to A7): images as thumbnails that
 * open full size, documents as chips with size, a short SHA-256 to copy, and the scan
 * state: "Scanning…", "Download" (only when clean) or "Blocked". An image the text
 * already shows inline is not repeated here.
 */
export function CommentAttachments({ ticketId, attachments, html = "" }: CommentAttachmentsProps) {
  const t = useT();
  const locale = useLocale();
  const [status, setStatus] = useState("");
  const images = attachments.filter(
    (file) => file.kind === "image" && !html.includes(attachmentUrl(ticketId, file.id)),
  );
  const documents = attachments.filter((file) => file.kind === "document");
  if (images.length === 0 && documents.length === 0) return null;

  return (
    <div className={styles.stored}>
      {images.length > 0 && (
        <ul className={styles.images} aria-label={t("activity.attachments.images")}>
          {images.map((file) => (
            <li key={file.id} className={styles.imageItem}>
              <a
                href={attachmentUrl(ticketId, file.id)}
                target="_blank"
                rel="noopener noreferrer"
                className={styles.imageLink}
                aria-label={t("activity.attachments.openFull", { name: file.fileName })}
              >
                <img
                  className={styles.imageThumb}
                  src={attachmentUrl(ticketId, file.id)}
                  alt={file.fileName}
                  width={file.width ?? undefined}
                  height={file.height ?? undefined}
                  loading="lazy"
                />
              </a>
              <span className={styles.meta}>
                {file.fileName} · {formatBytes(file.sizeBytes, locale)}
              </span>
            </li>
          ))}
        </ul>
      )}
      {documents.length > 0 && (
        <ul className={styles.documents} aria-label={t("activity.attachments.documents")}>
          {documents.map((file) => (
            <li key={file.id} className={styles.document}>
              <FileIcon kind="document" />
              <span className={styles.chipText}>
                <span className={styles.name}>{file.fileName}</span>
                <span className={styles.docMeta}>
                  <span className={styles.meta}>{formatBytes(file.sizeBytes, locale)}</span>
                  <HashCopy file={file} onCopied={setStatus} />
                </span>
              </span>
              <span className={styles.state}>
                <ScanState file={file} ticketId={ticketId} />
              </span>
            </li>
          ))}
        </ul>
      )}
      <p role="status" className={visuallyHidden}>
        {status}
      </p>
    </div>
  );
}

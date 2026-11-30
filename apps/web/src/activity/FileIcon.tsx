import type { AttachmentKind } from "./attachments";
import styles from "./Attachments.module.css";

const PATHS: Readonly<Record<AttachmentKind, string>> = {
  image: "M4 5h16v14H4zM4 16l5-5 4 4 2-2 5 5M15.5 9.5h.01",
  document: "M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6",
};

/** A small line icon for a file chip: a picture for an image, a page for a document. */
export function FileIcon({ kind }: { kind: AttachmentKind }) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false" className={styles.fileIcon}>
      <path d={PATHS[kind]} />
    </svg>
  );
}

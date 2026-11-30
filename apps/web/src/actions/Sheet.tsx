import { useEffect, useRef, type KeyboardEvent, type ReactNode } from "react";

import { useT } from "../i18n";
import { bevelRaised, bevelWell, titlebar, titlebarActive, windowFace } from "../styles/classes";
import { WindowIcon, type WindowIconKind } from "../ui";
import styles from "./Actions.module.css";

const FOCUSABLE =
  "a[href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), button:not(:disabled), [tabindex]:not([tabindex='-1'])";

export interface SheetProps {
  /** Id of the heading inside that names the dialog. */
  labelledBy: string;
  /** The title bar's text (already translated or API data); the heading names the dialog. */
  title: string;
  /** The title bar's icon. */
  icon: WindowIconKind;
  /** False while something must not be interrupted (a request in flight). */
  closable?: boolean;
  onClose: () => void;
  children: ReactNode;
}

/**
 * A modal side sheet for the action runner and the action catalog: it slides in over the
 * page from the right, focus moves in and stays inside (Tab wraps), Escape or the close
 * button closes it, and focus returns to the element that opened it.
 *
 * Drawn as a Workstation window (ADR 0020 U1): the bevelled frame, the solid green title
 * bar of the active window with its icon and the close control, and the content in the
 * sunken well. The heading inside the content names the dialog; the bar repeats it for the
 * eye only.
 *
 * Focus moves in only on open (the caller returns focus to its own trigger on close).
 * Content that already moved focus inside (the runner focuses its heading) keeps it.
 */
export function Sheet({ labelledBy, title, icon, closable = true, onClose, children }: SheetProps) {
  const t = useT();
  const ref = useRef<HTMLDivElement>(null);
  useEffect(function focusTheFirstControlOnOpen() {
    if (ref.current?.contains(document.activeElement) === true) return;
    ref.current?.querySelector<HTMLElement>(FOCUSABLE)?.focus();
  }, []);

  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === "Escape") {
      event.stopPropagation();
      if (closable) onClose();
      return;
    }
    if (event.key !== "Tab" || ref.current === null) return;
    const focusable = [...ref.current.querySelectorAll<HTMLElement>(FOCUSABLE)];
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (first === undefined || last === undefined) return;
    if (
      event.shiftKey &&
      (document.activeElement === first || !ref.current.contains(document.activeElement))
    ) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }

  return (
    <div className={styles.backdrop}>
      <div
        ref={ref}
        className={`${windowFace} ${bevelRaised} ${styles.sheet}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby={labelledBy}
        onKeyDown={onKeyDown}
      >
        <div className={`${titlebar} ${titlebarActive} ${styles.sheetBar}`}>
          <WindowIcon kind={icon} className={styles.windowIcon} />
          <span className={styles.sheetBarTitle} aria-hidden="true">
            {title}
          </span>
          <button
            type="button"
            className={styles.sheetClose}
            aria-label={t("actions.catalog.close")}
            disabled={!closable}
            onClick={() => onClose()}
          >
            <svg aria-hidden="true" viewBox="0 0 16 16" width="9" height="9">
              <path d="M3 3l10 10M13 3L3 13" stroke="currentColor" strokeWidth="2.5" />
            </svg>
          </button>
        </div>
        <div className={`${bevelWell} ${styles.sheetBody}`}>{children}</div>
      </div>
    </div>
  );
}

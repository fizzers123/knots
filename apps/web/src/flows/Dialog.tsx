import {
  useEffect,
  useId,
  useRef,
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
} from "react";

import { useT } from "../i18n";
import styles from "./Flows.module.css";

export interface DialogProps {
  title: string;
  /** What the dialog confirms; read out with the title. */
  description: ReactNode;
  children?: ReactNode;
  submitLabel: string;
  pending: boolean;
  /** Disables submit, for example until a required field is filled. */
  canSubmit?: boolean;
  danger?: boolean;
  onSubmit: () => void;
  onClose: () => void;
}

const FOCUSABLE = "a[href], input:not(:disabled), textarea:not(:disabled), button:not(:disabled)";

/** A modal confirmation: focus moves in, Tab stays inside, Escape and Cancel close it. */
export function Dialog({
  title,
  description,
  children,
  submitLabel,
  pending,
  canSubmit = true,
  danger = false,
  onSubmit,
  onClose,
}: DialogProps) {
  const t = useT();
  const id = useId();
  const ref = useRef<HTMLDivElement>(null);
  const titleId = `${id}-title`;
  const descriptionId = `${id}-description`;

  useEffect(() => {
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const first = ref.current?.querySelector<HTMLElement>("textarea, input");
    (first ?? ref.current?.querySelector<HTMLElement>(FOCUSABLE))?.focus();
    return () => previous?.focus();
  }, []);

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape") {
      event.stopPropagation();
      onClose();
      return;
    }
    if (event.key !== "Tab" || ref.current === null) return;
    const focusable = [...ref.current.querySelectorAll<HTMLElement>(FOCUSABLE)];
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

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (pending || !canSubmit) return;
    onSubmit();
  };

  return (
    <div className={styles.backdrop}>
      <div
        ref={ref}
        className={styles.dialog}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descriptionId}
        onKeyDown={onKeyDown}
      >
        <h2 id={titleId} className={styles.h2}>
          {title}
        </h2>
        <div id={descriptionId} className={styles.dialogBody}>
          {description}
        </div>
        <form noValidate onSubmit={submit}>
          {children}
          <div className={styles.dialogActions}>
            <button type="button" className={styles.button} onClick={onClose}>
              {t("flows.dialog.cancel")}
            </button>
            <button
              type="submit"
              className={`${styles.button} ${danger ? styles.danger : styles.primary}`}
              disabled={pending || !canSubmit}
            >
              {pending ? t("flows.dialog.pending") : submitLabel}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export interface NoteFieldProps {
  label: string;
  hint?: string;
  value: string;
  required: boolean;
  maxLength: number;
  onChange: (value: string) => void;
}

export function NoteField({ label, hint, value, required, maxLength, onChange }: NoteFieldProps) {
  const id = useId();
  const hintId = `${id}-hint`;
  return (
    <div className={styles.field}>
      <label htmlFor={id} className={styles.label}>
        {label}
      </label>
      {hint !== undefined ? (
        <p id={hintId} className={styles.muted}>
          {hint}
        </p>
      ) : null}
      <textarea
        id={id}
        className={styles.textarea}
        rows={3}
        maxLength={maxLength}
        required={required}
        aria-required={required}
        aria-describedby={hint !== undefined ? hintId : undefined}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
    </div>
  );
}

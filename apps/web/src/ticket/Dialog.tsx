import {
  useEffect,
  useId,
  useRef,
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
} from "react";

import { useT } from "../i18n";
import { Button } from "../ui";
import styles from "./TicketPage.module.css";

export interface DialogProps {
  title: string;
  /** What the dialog confirms; read out with the title. */
  description: ReactNode;
  children?: ReactNode;
  submitLabel: string;
  pending: boolean;
  /** Disables submit, for example until a required reason is filled in. */
  canSubmit?: boolean;
  onSubmit: () => void;
  onClose: () => void;
}

const FOCUSABLE =
  "a[href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), button:not(:disabled)";

/** Keys inside the dialog never reach the page's shortcuts. */
function keepFromThePageShortcuts(event: KeyboardEvent<HTMLDivElement>): void {
  event.stopPropagation();
}

/**
 * A modal confirmation for the ticket page: focus moves in, Tab stays inside, Escape and
 * Cancel close it, and focus returns to the control that opened it.
 */
export function Dialog(props: DialogProps) {
  const { title, description, children, submitLabel, pending, canSubmit = true } = props;
  const { onSubmit, onClose } = props;
  const t = useT();
  const id = useId();
  const ref = useRef<HTMLDivElement>(null);
  const titleId = `${id}-title`;
  const descriptionId = `${id}-description`;

  useEffect(() => {
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const first = ref.current?.querySelector<HTMLElement>("textarea, input, select");
    (first ?? ref.current?.querySelector<HTMLElement>(FOCUSABLE))?.focus();
    return () => previous?.focus();
  }, []);

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    keepFromThePageShortcuts(event);
    if (event.key === "Escape") {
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
        <h2 id={titleId} className={styles.dialogTitle}>
          {title}
        </h2>
        <div id={descriptionId} className={styles.dialogBody}>
          {description}
        </div>
        <form noValidate onSubmit={submit} className={styles.dialogForm}>
          {children}
          <div className={styles.dialogActions}>
            <Button onClick={onClose}>{t("ticket.dialog.cancel")}</Button>
            <Button type="submit" variant="primary" disabled={pending || !canSubmit}>
              {pending ? t("ticket.dialog.pending") : submitLabel}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
}

export interface ReasonFieldProps {
  label: string;
  hint?: string;
  value: string;
  maxLength: number;
  /** Default true. */
  required?: boolean;
  onChange: (value: string) => void;
}

/** A free-text reason, sent as the note of the change. */
export function ReasonField(props: ReasonFieldProps) {
  const { label, hint, value, maxLength, required = true, onChange } = props;
  const id = useId();
  const hintId = `${id}-hint`;
  return (
    <div className={styles.field}>
      <label htmlFor={id} className={styles.fieldLabel}>
        {label}
      </label>
      {hint === undefined ? null : (
        <p id={hintId} className={styles.muted}>
          {hint}
        </p>
      )}
      <textarea
        id={id}
        className={styles.textarea}
        rows={3}
        maxLength={maxLength}
        required={required}
        aria-required={required}
        aria-describedby={hint === undefined ? undefined : hintId}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
    </div>
  );
}

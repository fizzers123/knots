import { Link } from "@tanstack/react-router";
import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";

import { useT } from "../i18n";
import { bevelRaised } from "../styles/classes";
import { Button, buttonClassName, PageHeader, Window, type WindowIconKind } from "../ui";
import { portalCrumbs } from "./crumbs";
import { FREE_TEXT_MAX, type FieldError, type FieldErrors } from "./form";
import { PORTAL_PATHS } from "./paths";
import styles from "./Portal.module.css";

export interface WizardState<S extends string, F extends string> {
  baseId: string;
  step: S;
  index: number;
  errors: FieldErrors<F>;
  general: FieldError | undefined;
  /** Bumped whenever errors are shown, so the summary takes focus again. */
  attempt: number;
  go: (step: S) => void;
  showErrors: (errors: FieldErrors<F>, general?: FieldError) => void;
  clearErrors: () => void;
  fieldId: (field: F) => string;
  errorId: (field: F) => string;
}

/**
 * `initialStep` starts the wizard further on (a preset filled the earlier steps); the
 * steps before it count as done and Back still reaches them.
 */
export function useWizard<S extends string, F extends string>(
  steps: readonly S[],
  initialStep?: S,
): WizardState<S, F> {
  const baseId = useId();
  const [index, setIndex] = useState(() =>
    initialStep === undefined ? 0 : Math.max(0, steps.indexOf(initialStep)),
  );
  const [errors, setErrors] = useState<FieldErrors<F>>({});
  const [general, setGeneral] = useState<FieldError | undefined>(undefined);
  const [attempt, setAttempt] = useState(0);

  const go = useCallback(
    (step: S) => {
      const next = steps.indexOf(step);
      if (next >= 0) setIndex(next);
    },
    [steps],
  );
  const showErrors = useCallback((next: FieldErrors<F>, nextGeneral?: FieldError) => {
    setErrors(next);
    setGeneral(nextGeneral);
    setAttempt((n) => n + 1);
  }, []);
  const clearErrors = useCallback(() => {
    setErrors({});
    setGeneral(undefined);
  }, []);

  const step = steps[index] ?? steps[0];
  if (step === undefined) throw new Error("A wizard needs at least one step");
  return {
    baseId,
    step,
    index,
    errors,
    general,
    attempt,
    go,
    showErrors,
    clearErrors,
    fieldId: (field) => `${baseId}-${field}`,
    errorId: (field) => `${baseId}-${field}-error`,
  };
}

/** `aria-describedby` and `aria-invalid` of a control with an optional hint. */
export function controlProps<S extends string, F extends string>(
  wizard: WizardState<S, F>,
  field: F,
  ...hintIds: string[]
) {
  const invalid = wizard.errors[field] !== undefined;
  const describedBy = [...hintIds, invalid ? wizard.errorId(field) : ""].filter(Boolean).join(" ");
  return {
    id: wizard.fieldId(field),
    "aria-invalid": invalid ? true : undefined,
    "aria-describedby": describedBy === "" ? undefined : describedBy,
  } as const;
}

export interface WizardFrameProps<S extends string, F extends string> {
  wizard: WizardState<S, F>;
  steps: readonly S[];
  /** Catalog key prefix of the form, for example `portal.report`; also the window id. */
  prefix: string;
  /** The icon of the form's window. */
  icon: WindowIconKind;
  /** Field order for the error summary. */
  fieldOrder: readonly F[];
  fieldLabel: (field: F) => string;
  /** Called with the current step on Continue or Submit. */
  onNext: () => void;
  submitting: boolean;
  children: ReactNode;
}

/**
 * The step-by-step frame every portal form uses: progress list, step heading (focused on
 * each step change), error summary (focused when shown, each entry moves focus to its
 * field), and Back / Continue / Submit. The form pages own their values and checks.
 *
 * Focus follows the change: the error summary when errors were shown, otherwise the
 * heading of a new step. Nothing moves on the first render, where the h1 starts. The step
 * heading is the page's only h2. The step's fields sit in a window under it (h3), whose
 * title names the thing being written, never a field: the e2e specs find fields by label.
 */
export function WizardFrame<S extends string, F extends string>({
  wizard,
  steps,
  prefix,
  icon,
  fieldOrder,
  fieldLabel,
  onNext,
  submitting,
  children,
}: WizardFrameProps<S, F>) {
  const t = useT();
  const summaryRef = useRef<HTMLDivElement>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const titleId = `${wizard.baseId}-title`;
  const last = wizard.index === steps.length - 1;
  const listed = fieldOrder.filter((field) => wizard.errors[field] !== undefined);
  const showSummary = listed.length > 0 || wizard.general !== undefined;

  const seen = useRef({ index: wizard.index, attempt: wizard.attempt });
  useEffect(() => {
    const previous = seen.current;
    seen.current = { index: wizard.index, attempt: wizard.attempt };
    if (wizard.attempt !== previous.attempt && summaryRef.current !== null) {
      summaryRef.current.focus();
    } else if (wizard.index !== previous.index) {
      headingRef.current?.focus();
    }
  }, [wizard.index, wizard.attempt]);

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!submitting) onNext();
  };
  const previous = steps[wizard.index - 1];
  const title = t(`${prefix}.title`);

  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={portalCrumbs(t, { label: title })}
        title={title}
        titleId={titleId}
        description={t(`${prefix}.intro`)}
      />

      <form className={styles.wizard} onSubmit={onSubmit} noValidate aria-labelledby={titleId}>
        <div className={`${bevelRaised} ${styles.stepper}`}>
          <nav aria-label={t("portal.wizard.progress")} className={styles.progressNav}>
            <ol className={styles.progress}>
              {steps.map((step, index) => (
                <li
                  key={step}
                  className={styles.progressStep}
                  aria-current={index === wizard.index ? "step" : undefined}
                  data-done={index < wizard.index ? "true" : undefined}
                >
                  <span className={styles.progressNumber} aria-hidden="true">
                    {index + 1}
                  </span>
                  <span>
                    {t(`${prefix}.step.${step}`)}
                    {index < wizard.index && (
                      <span className="visually-hidden"> {t("portal.wizard.done")}</span>
                    )}
                  </span>
                </li>
              ))}
            </ol>
          </nav>
          <h2 ref={headingRef} tabIndex={-1} className={styles.stepTitle}>
            {t("portal.wizard.stepOf", {
              number: wizard.index + 1,
              total: steps.length,
              name: t(`${prefix}.step.${wizard.step}`),
            })}
          </h2>
        </div>

        {showSummary && (
          <div
            ref={summaryRef}
            className={styles.summary}
            role="alert"
            tabIndex={-1}
            aria-labelledby={`${wizard.baseId}-summary-title`}
          >
            <h3 id={`${wizard.baseId}-summary-title`} className={styles.summaryTitle}>
              {listed.length > 0
                ? t("portal.wizard.fixErrors", { count: listed.length })
                : t("portal.wizard.notSent")}
            </h3>
            {wizard.general !== undefined && <p>{t(wizard.general.key, wizard.general.params)}</p>}
            {listed.length > 0 && (
              <ul className={styles.summaryList}>
                {listed.map((field) => {
                  const error = wizard.errors[field];
                  if (error === undefined) return null;
                  return (
                    <li key={field}>
                      <button
                        type="button"
                        className={styles.linkButton}
                        onClick={() => document.getElementById(wizard.fieldId(field))?.focus()}
                      >
                        {t("portal.wizard.errorEntry", {
                          field: fieldLabel(field),
                          message: t(error.key, error.params),
                        })}
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        )}

        <Window
          id={`${prefix}.form`}
          title={t(`${prefix}.window`)}
          icon={icon}
          headingLevel={3}
          initiallyActive
        >
          {children}

          <div className={styles.actions}>
            {previous !== undefined && (
              <Button
                onClick={() => {
                  wizard.clearErrors();
                  wizard.go(previous);
                }}
              >
                {t("portal.wizard.back")}
              </Button>
            )}
            <Button
              type="submit"
              variant="primary"
              disabled={submitting}
              aria-disabled={submitting || undefined}
            >
              {last
                ? submitting
                  ? t("portal.wizard.submitting")
                  : t(`${prefix}.submit`)
                : t("portal.wizard.continue")}
            </Button>
            <Link to={PORTAL_PATHS.portal} className={styles.cancelLink}>
              {t("portal.wizard.cancel")}
            </Link>
          </div>
        </Window>
      </form>
    </div>
  );
}

export function ErrorText<S extends string, F extends string>({
  wizard,
  field,
}: {
  wizard: WizardState<S, F>;
  field: F;
}) {
  const t = useT();
  const error = wizard.errors[field];
  if (error === undefined) return null;
  return (
    <p id={wizard.errorId(field)} className={styles.fieldError}>
      {t(error.key, error.params)}
    </p>
  );
}

/** The one free-text field of a form: plain text with a markdown hint and a counter. */
export function FreeTextField<S extends string, F extends string>({
  wizard,
  field,
  label,
  hint,
  value,
  onChange,
}: {
  wizard: WizardState<S, F>;
  field: F;
  label: string;
  hint: string;
  value: string;
  onChange: (value: string) => void;
}) {
  const t = useT();
  const hintId = `${wizard.fieldId(field)}-hint`;
  const counterId = `${wizard.fieldId(field)}-counter`;
  const remaining = FREE_TEXT_MAX - value.length;
  return (
    <div className={styles.field}>
      <label htmlFor={wizard.fieldId(field)} className={styles.label}>
        {label}
      </label>
      <p id={hintId} className={styles.hint}>
        {hint} {t("portal.freeText.markdownHint")}
      </p>
      <textarea
        {...controlProps(wizard, field, hintId, counterId)}
        className={styles.textarea}
        value={value}
        rows={8}
        aria-required="true"
        onChange={(event) => onChange(event.target.value)}
      />
      <p
        id={counterId}
        className={remaining < 0 ? styles.counterOver : styles.counter}
        aria-live="polite"
      >
        {remaining < 0
          ? t("portal.freeText.over", { count: -remaining, max: FREE_TEXT_MAX })
          : t("portal.freeText.counter", { count: value.length, max: FREE_TEXT_MAX })}
      </p>
      <ErrorText wizard={wizard} field={field} />
    </div>
  );
}

/** A labelled value on the review step. */
export interface ReviewItem<S extends string> {
  id: string;
  label: string;
  value: ReactNode;
  /** The step that sets it; without one (a value nobody can change) there is no "Change". */
  step?: S;
}

export function ReviewList<S extends string, F extends string>({
  wizard,
  items,
  stepName,
}: {
  wizard: WizardState<S, F>;
  items: readonly ReviewItem<S>[];
  stepName: (step: S) => string;
}) {
  const t = useT();
  return (
    <>
      <p className={styles.hint}>{t("portal.review.intro")}</p>
      <dl className={styles.review}>
        {items.map((item) => (
          <div key={item.id} className={styles.reviewRow}>
            <dt className={styles.reviewLabel}>{item.label}</dt>
            <dd className={styles.reviewValue}>{item.value}</dd>
            {item.step === undefined ? null : (
              <dd className={styles.reviewChange}>
                <ChangeButton
                  label={t("portal.review.change", { name: item.label, step: stepName(item.step) })}
                  onClick={() => {
                    wizard.clearErrors();
                    if (item.step !== undefined) wizard.go(item.step);
                  }}
                />
              </dd>
            )}
          </div>
        ))}
      </dl>
    </>
  );
}

function ChangeButton({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <button type="button" className={styles.linkButton} onClick={onClick}>
      {label}
    </button>
  );
}

/**
 * Shown in place of the form once the server has created the work item. The h1 takes
 * focus, so a screen reader hears that it was sent.
 */
export function Confirmation({
  prefix,
  title,
  ticketId,
  children,
  onAgain,
  againLabel,
}: {
  /** Catalog key prefix of the form: the breadcrumb names the form. */
  prefix: string;
  title: string;
  ticketId: string;
  children?: ReactNode;
  onAgain: () => void;
  againLabel: string;
}) {
  const t = useT();
  const titleId = `${useId()}-title`;
  const titleRef = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    titleRef.current?.focus();
  }, []);
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={portalCrumbs(t, { label: t(`${prefix}.title`) })}
        title={title}
        titleId={titleId}
        titleRef={titleRef}
      />
      <Window
        id="portal.confirmation"
        title={t("portal.confirmation.window")}
        icon="seal"
        initiallyActive
        className={styles.narrow ?? ""}
      >
        <div className={styles.confirmation} role="status">
          <p>
            {t("portal.confirmation.created")}{" "}
            <Link to={PORTAL_PATHS.request} params={{ ticketId }} className={styles.ticketId}>
              {ticketId}
            </Link>
          </p>
          <p>{t("portal.confirmation.follow")}</p>
        </div>
        {children}
        <div className={styles.actions}>
          <Link to={PORTAL_PATHS.requests} className={buttonClassName("primary")}>
            {t("portal.confirmation.myRequests")}
          </Link>
          <Button onClick={onAgain}>{againLabel}</Button>
        </div>
      </Window>
    </div>
  );
}

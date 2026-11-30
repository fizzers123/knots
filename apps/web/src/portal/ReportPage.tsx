import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useSearch } from "@tanstack/react-router";
import { useState } from "react";

import { useT } from "../i18n";
import { MY_REQUESTS_KEY, postSecurityReport, type MyRequest } from "./api";
import { submitErrors } from "./errors";
import { hasErrors } from "./form";
import { useFormatDateTime } from "./format";
import styles from "./Portal.module.css";
import {
  AFFECTED,
  CATEGORIES,
  emptyReport,
  REPORT_FIELD_STEP,
  REPORT_SERVER_FIELDS,
  REPORT_STEPS,
  reportBody,
  validateReportSearch,
  validateReportStep,
  type Affected,
  type ReportCategory,
  type ReportField,
  type ReportValues,
} from "./report";
import {
  Confirmation,
  controlProps,
  ErrorText,
  FreeTextField,
  ReviewList,
  useWizard,
  WizardFrame,
} from "./Wizard";

const FIELD_ORDER: readonly ReportField[] = [
  "category",
  "occurredDate",
  "occurredTime",
  "affected",
  "description",
];

/**
 * "Report a security issue" (SEC-RPT): what happened and when, what was affected, the
 * description (the only free text), review, then the confirmation with the new ID.
 */
export function ReportPage() {
  const [created, setCreated] = useState<MyRequest | null>(null);
  const [round, setRound] = useState(0);
  const t = useT();
  const search: Record<string, unknown> = useSearch({ strict: false });
  const preset = validateReportSearch(search).category;
  if (created !== null) {
    return (
      <Confirmation
        prefix="portal.report"
        title={t("portal.report.confirmation")}
        ticketId={created.ticketId}
        againLabel={t("portal.report.again")}
        onAgain={() => {
          setCreated(null);
          setRound((n) => n + 1);
        }}
      />
    );
  }
  return (
    <ReportForm key={`${String(round)}-${preset ?? ""}`} preset={preset} onCreated={setCreated} />
  );
}

function ReportForm({
  preset,
  onCreated,
}: {
  /** A category chosen by a preset tile: the form starts at step 2. */
  preset: ReportCategory | undefined;
  onCreated: (item: MyRequest) => void;
}) {
  const t = useT();
  const formatDateTime = useFormatDateTime();
  const queryClient = useQueryClient();
  const wizard = useWizard<(typeof REPORT_STEPS)[number], ReportField>(
    REPORT_STEPS,
    preset === undefined ? undefined : "affected",
  );
  const [values, setValues] = useState<ReportValues>(() => emptyReport(new Date(), preset));
  const set = <K extends keyof ReportValues>(key: K, value: ReportValues[K]) =>
    setValues((current) => ({ ...current, [key]: value }));

  const create = useMutation({
    mutationFn: postSecurityReport,
    onSuccess: async (item) => {
      await queryClient.invalidateQueries({ queryKey: MY_REQUESTS_KEY });
      onCreated(item);
    },
    onError: (error) => {
      const { fields, general } = submitErrors(error, REPORT_SERVER_FIELDS);
      const first = FIELD_ORDER.find((field) => fields[field] !== undefined);
      if (first !== undefined) wizard.go(REPORT_FIELD_STEP[first]);
      wizard.showErrors(fields, general);
    },
  });

  const onNext = () => {
    const errors = validateReportStep(wizard.step, values, new Date());
    if (hasErrors(errors)) {
      const first = FIELD_ORDER.find((field) => errors[field] !== undefined);
      if (wizard.step === "review" && first !== undefined) wizard.go(REPORT_FIELD_STEP[first]);
      wizard.showErrors(errors);
      return;
    }
    wizard.clearErrors();
    if (wizard.step !== "review") {
      const next = REPORT_STEPS[wizard.index + 1];
      if (next !== undefined) wizard.go(next);
      return;
    }
    const body = reportBody(values);
    if (body === undefined) {
      wizard.showErrors({}, { key: "portal.error.invalid" });
      return;
    }
    create.mutate(body);
  };

  const fieldLabel = (field: ReportField) => t(`portal.report.field.${field}`);
  const toggle = (item: Affected, on: boolean) =>
    set("affected", on ? [...values.affected, item] : values.affected.filter((v) => v !== item));

  const categoryHint = `${wizard.baseId}-category-hint`;
  const timeHint = `${wizard.baseId}-time-hint`;
  const affectedHint = `${wizard.baseId}-affected-hint`;

  return (
    <WizardFrame
      wizard={wizard}
      steps={REPORT_STEPS}
      prefix="portal.report"
      icon="alert"
      fieldOrder={FIELD_ORDER}
      fieldLabel={fieldLabel}
      onNext={onNext}
      submitting={create.isPending}
    >
      {wizard.step === "what" && (
        <>
          <fieldset
            className={styles.fieldset}
            aria-describedby={[
              categoryHint,
              wizard.errors.category ? wizard.errorId("category") : "",
            ]
              .filter(Boolean)
              .join(" ")}
          >
            <legend className={styles.label}>{fieldLabel("category")}</legend>
            <p id={categoryHint} className={styles.hint}>
              {t("portal.report.categoryHint")}
            </p>
            <ul className={styles.choices}>
              {CATEGORIES.map((category, index) => {
                const id =
                  index === 0
                    ? wizard.fieldId("category")
                    : `${wizard.baseId}-category-${category}`;
                return (
                  <li key={category} className={styles.choice}>
                    <input
                      id={id}
                      type="radio"
                      name={`${wizard.baseId}-category`}
                      value={category}
                      checked={values.category === category}
                      onChange={() => set("category", category)}
                    />
                    <label htmlFor={id}>
                      <span className={styles.choiceName}>
                        {t(`portal.report.category.${category}`)}
                      </span>
                      <span className={styles.choiceHint}>
                        {t(`portal.report.categoryHelp.${category}`)}
                      </span>
                    </label>
                  </li>
                );
              })}
            </ul>
            <ErrorText wizard={wizard} field="category" />
          </fieldset>
          <div className={styles.row}>
            <div className={styles.field}>
              <label htmlFor={wizard.fieldId("occurredDate")} className={styles.label}>
                {fieldLabel("occurredDate")}
              </label>
              <input
                {...controlProps(wizard, "occurredDate")}
                className={styles.input}
                type="date"
                aria-required="true"
                value={values.occurredDate}
                onChange={(event) => set("occurredDate", event.target.value)}
              />
              <ErrorText wizard={wizard} field="occurredDate" />
            </div>
            <div className={styles.field}>
              <label htmlFor={wizard.fieldId("occurredTime")} className={styles.label}>
                {fieldLabel("occurredTime")}
              </label>
              <input
                {...controlProps(wizard, "occurredTime", timeHint)}
                className={styles.input}
                type="time"
                value={values.occurredTime}
                onChange={(event) => set("occurredTime", event.target.value)}
              />
              <p id={timeHint} className={styles.hint}>
                {t("portal.report.timeHint")}
              </p>
              <ErrorText wizard={wizard} field="occurredTime" />
            </div>
          </div>
        </>
      )}

      {wizard.step === "affected" && preset !== undefined && values.category === preset && (
        <p className={styles.hint}>
          {t("portal.report.presetNote", {
            category: t(`portal.report.category.${preset}`),
            date: formatDateTime(`${values.occurredDate}T12:00:00`, "date"),
          })}
        </p>
      )}

      {wizard.step === "affected" && (
        <fieldset
          className={styles.fieldset}
          aria-describedby={[affectedHint, wizard.errors.affected ? wizard.errorId("affected") : ""]
            .filter(Boolean)
            .join(" ")}
        >
          <legend className={styles.label}>{fieldLabel("affected")}</legend>
          <p id={affectedHint} className={styles.hint}>
            {t("portal.report.affectedHint")}
          </p>
          <ul className={styles.choices}>
            {AFFECTED.map((item, index) => {
              const id =
                index === 0 ? wizard.fieldId("affected") : `${wizard.baseId}-affected-${item}`;
              return (
                <li key={item} className={styles.choice}>
                  <input
                    id={id}
                    type="checkbox"
                    checked={values.affected.includes(item)}
                    onChange={(event) => toggle(item, event.target.checked)}
                  />
                  <label htmlFor={id}>
                    <span className={styles.choiceName}>{t(`portal.report.affected.${item}`)}</span>
                  </label>
                </li>
              );
            })}
          </ul>
          <ErrorText wizard={wizard} field="affected" />
        </fieldset>
      )}

      {wizard.step === "description" && (
        <FreeTextField
          wizard={wizard}
          field="description"
          label={fieldLabel("description")}
          hint={t("portal.report.descriptionHint")}
          value={values.description}
          onChange={(value) => set("description", value)}
        />
      )}

      {wizard.step === "review" && (
        <ReviewList
          wizard={wizard}
          stepName={(step) => t(`portal.report.step.${step}`)}
          items={[
            {
              id: "category",
              label: fieldLabel("category"),
              value: values.category === "" ? "" : t(`portal.report.category.${values.category}`),
              step: "what",
            },
            {
              id: "occurred",
              label: t("portal.report.review.occurred"),
              value:
                values.occurredTime === ""
                  ? t("portal.report.review.dateOnly", {
                      date: formatDateTime(`${values.occurredDate}T12:00:00`, "date"),
                    })
                  : formatDateTime(`${values.occurredDate}T${values.occurredTime}:00`, "dateTime"),
              step: "what",
            },
            {
              id: "affected",
              label: fieldLabel("affected"),
              value: (
                <ul className={styles.plainList}>
                  {AFFECTED.filter((item) => values.affected.includes(item)).map((item) => (
                    <li key={item}>{t(`portal.report.affected.${item}`)}</li>
                  ))}
                </ul>
              ),
              step: "affected",
            },
            {
              id: "description",
              label: fieldLabel("description"),
              value: <span className={styles.freeText}>{values.description}</span>,
              step: "description",
            },
          ]}
        />
      )}
    </WizardFrame>
  );
}

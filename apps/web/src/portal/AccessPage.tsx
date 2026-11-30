import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useDeferredValue, useState } from "react";

import { meQueryOptions } from "../home/queries";
import { useT } from "../i18n";
import { PageHeader } from "../ui";
import {
  ACCESS_FIELD_STEP,
  ACCESS_SERVER_FIELDS,
  accessBody,
  accessSteps,
  emptyAccess,
  forUserId,
  isPrivileged,
  validateAccessStep,
  type AccessField,
  type AccessStep,
  type AccessValues,
} from "./access";
import {
  ENTITLEMENT_QUERY_MIN,
  entitlementSearchQueryOptions,
  MY_REQUESTS_KEY,
  postAccessRequest,
  type Entitlement,
  type MyRequest,
} from "./api";
import { portalCrumbs } from "./crumbs";
import { errorMessage, submitErrors, translateError } from "./errors";
import { hasErrors } from "./form";
import { useFormatDateTime } from "./format";
import styles from "./Portal.module.css";
import { SodFollowUp, SodPreview } from "./Sod";
import {
  Confirmation,
  controlProps,
  ErrorText,
  FreeTextField,
  ReviewList,
  useWizard,
  WizardFrame,
  type WizardState,
} from "./Wizard";

type Step = AccessStep;

const FIELD_ORDER: readonly AccessField[] = [
  "forWhom",
  "reportUserId",
  "entitlement",
  "startDate",
  "endDate",
  "justification",
];

interface Me {
  id: string;
  displayName: string;
}

/** A person who reports to the caller (`getMe.directReports`, the directory). */
interface Report {
  id: string;
  displayName: string;
}

/**
 * "Request access" (ACC-REQ): for whom, the entitlement from the catalog (with its SoD
 * conflicts), the period, the justification (the only free text), review, confirmation.
 */
export function AccessPage() {
  const t = useT();
  const me = useQuery(meQueryOptions);
  const [created, setCreated] = useState<MyRequest | null>(null);
  const [round, setRound] = useState(0);
  if (created !== null) {
    return (
      <Confirmation
        prefix="portal.access"
        title={t("portal.access.confirmation")}
        ticketId={created.ticketId}
        againLabel={t("portal.access.again")}
        onAgain={() => {
          setCreated(null);
          setRound((n) => n + 1);
        }}
      >
        <SodFollowUp created={created} />
      </Confirmation>
    );
  }
  if (me.data === undefined) {
    return (
      <div className={styles.page}>
        <PageHeader
          breadcrumbs={portalCrumbs(t, { label: t("portal.access.title") })}
          title={t("portal.access.title")}
        />
        {me.isError ? (
          <p role="alert">{translateError(t, errorMessage(me.error))}</p>
        ) : (
          <p role="status" className={styles.hint}>
            {t("common.loading")}
          </p>
        )}
      </div>
    );
  }
  return (
    <AccessForm
      key={round}
      me={me.data.user}
      reports={me.data.directReports ?? []}
      onCreated={setCreated}
    />
  );
}

function EntitlementPicker({
  wizard,
  selected,
  onSelect,
}: {
  wizard: WizardState<Step, AccessField>;
  selected: Entitlement | null;
  onSelect: (entitlement: Entitlement) => void;
}) {
  const t = useT();
  const [query, setQuery] = useState("");
  const deferred = useDeferredValue(query);
  const results = useQuery({
    ...entitlementSearchQueryOptions(deferred),
    placeholderData: keepPreviousData,
  });
  const searchId = `${wizard.baseId}-entitlement-search`;
  const searchHint = `${searchId}-hint`;
  const legendId = `${wizard.baseId}-entitlement-legend`;
  const items = results.data?.items ?? [];
  const selectedMissingFromResults =
    selected !== null && !items.some((item) => item.id === selected.id);
  const shown = selectedMissingFromResults ? [selected, ...items] : items;

  return (
    <>
      <div className={styles.field}>
        <label htmlFor={searchId} className={styles.label}>
          {t("portal.access.search")}
        </label>
        <p id={searchHint} className={styles.hint}>
          {t("portal.access.searchHint", { min: ENTITLEMENT_QUERY_MIN })}
        </p>
        <input
          id={searchId}
          type="search"
          className={styles.input}
          value={query}
          maxLength={200}
          aria-describedby={searchHint}
          onChange={(event) => setQuery(event.target.value)}
        />
      </div>
      <fieldset
        className={styles.fieldset}
        aria-labelledby={legendId}
        aria-describedby={wizard.errors.entitlement ? wizard.errorId("entitlement") : undefined}
        aria-busy={results.isFetching || undefined}
      >
        <legend id={legendId} className={styles.label}>
          {t("portal.access.field.entitlement")}
        </legend>
        {results.isPending ? (
          <p role="status" className={styles.hint}>
            {t("common.loading")}
          </p>
        ) : results.isError && shown.length === 0 ? (
          <p role="alert">{translateError(t, errorMessage(results.error))}</p>
        ) : shown.length === 0 ? (
          <p role="status" className={styles.hint}>
            {t("portal.access.noResults")}
          </p>
        ) : (
          <ul className={styles.choices}>
            {shown.map((item, index) => {
              const id =
                index === 0 ? wizard.fieldId("entitlement") : `${wizard.baseId}-ent-${item.id}`;
              const descriptionId = `${id}-description`;
              return (
                <li key={item.id} className={styles.choice}>
                  <input
                    id={id}
                    type="radio"
                    name={`${wizard.baseId}-entitlement`}
                    checked={selected?.id === item.id}
                    aria-describedby={descriptionId}
                    onChange={() => onSelect(item)}
                  />
                  <label htmlFor={id}>
                    <span className={styles.choiceName}>{item.name}</span>
                    <span id={descriptionId} className={styles.choiceHint}>
                      {t("portal.access.entitlementMeta", {
                        kind: t(`portal.entitlementKind.${item.kind}`),
                        risk: t(`portal.risk.${item.riskClass}`),
                      })}
                      {item.description !== undefined && item.description !== ""
                        ? ` ${item.description}`
                        : ""}
                    </span>
                  </label>
                </li>
              );
            })}
          </ul>
        )}
        <ErrorText wizard={wizard} field="entitlement" />
      </fieldset>
      {selected !== null && <SodPreview entitlement={selected} headingLevel={4} />}
    </>
  );
}

function AccessForm({
  me,
  reports,
  onCreated,
}: {
  me: Me;
  reports: readonly Report[];
  onCreated: (item: MyRequest) => void;
}) {
  const t = useT();
  const formatDateTime = useFormatDateTime();
  const queryClient = useQueryClient();
  const steps = accessSteps(reports.length);
  const wizard = useWizard<Step, AccessField>(steps);
  const [values, setValues] = useState<AccessValues>(() =>
    emptyAccess(new Date(), reports.length === 0 ? "self" : ""),
  );
  const set = <K extends keyof AccessValues>(key: K, value: AccessValues[K]) =>
    setValues((current) => ({ ...current, [key]: value }));

  const create = useMutation({
    mutationFn: postAccessRequest,
    onSuccess: async (item) => {
      await queryClient.invalidateQueries({ queryKey: MY_REQUESTS_KEY });
      onCreated(item);
    },
    onError: (error) => {
      const { fields, general } = submitErrors(error, ACCESS_SERVER_FIELDS);
      const first = FIELD_ORDER.find((field) => fields[field] !== undefined);
      if (first !== undefined) wizard.go(ACCESS_FIELD_STEP[first]);
      wizard.showErrors(fields, general);
    },
  });

  const onNext = () => {
    const errors = validateAccessStep(wizard.step, values, me.id, new Date());
    if (hasErrors(errors)) {
      const first = FIELD_ORDER.find((field) => errors[field] !== undefined);
      if (wizard.step === "review" && first !== undefined) wizard.go(ACCESS_FIELD_STEP[first]);
      wizard.showErrors(errors);
      return;
    }
    wizard.clearErrors();
    if (wizard.step !== "review") {
      const next = steps[wizard.index + 1];
      if (next !== undefined) wizard.go(next);
      return;
    }
    const body = accessBody(values, me.id);
    if (body === undefined) {
      wizard.showErrors({}, { key: "portal.error.invalid" });
      return;
    }
    create.mutate(body);
  };

  const fieldLabel = (field: AccessField) => t(`portal.access.field.${field}`);
  const privileged = isPrivileged(values.entitlement);
  const userHint = `${wizard.baseId}-user-hint`;
  const endHint = `${wizard.baseId}-end-hint`;
  const forWhomIds = { self: wizard.fieldId("forWhom"), report: `${wizard.baseId}-for-report` };

  return (
    <WizardFrame
      wizard={wizard}
      steps={steps}
      prefix="portal.access"
      icon="key"
      fieldOrder={FIELD_ORDER}
      fieldLabel={fieldLabel}
      onNext={onNext}
      submitting={create.isPending}
    >
      {wizard.step === "person" && (
        <fieldset
          className={styles.fieldset}
          aria-describedby={wizard.errors.forWhom ? wizard.errorId("forWhom") : undefined}
        >
          <legend className={styles.label}>{fieldLabel("forWhom")}</legend>
          <ul className={styles.choices}>
            <li className={styles.choice}>
              <input
                id={forWhomIds.self}
                type="radio"
                name={`${wizard.baseId}-for`}
                checked={values.forWhom === "self"}
                onChange={() => set("forWhom", "self")}
              />
              <label htmlFor={forWhomIds.self}>
                <span className={styles.choiceName}>
                  {t("portal.access.forSelf", { name: me.displayName })}
                </span>
              </label>
            </li>
            <li className={styles.choice}>
              <input
                id={forWhomIds.report}
                type="radio"
                name={`${wizard.baseId}-for`}
                checked={values.forWhom === "report"}
                disabled={reports.length === 0}
                onChange={() => set("forWhom", "report")}
              />
              <label htmlFor={forWhomIds.report}>
                <span className={styles.choiceName}>{t("portal.access.forReport")}</span>
                <span className={styles.choiceHint}>
                  {reports.length === 0
                    ? t("portal.access.noReports")
                    : t("portal.access.forReportHint")}
                </span>
              </label>
            </li>
          </ul>
          <ErrorText wizard={wizard} field="forWhom" />
          {values.forWhom === "report" && (
            <div className={styles.field}>
              <label htmlFor={wizard.fieldId("reportUserId")} className={styles.label}>
                {fieldLabel("reportUserId")}
              </label>
              <p id={userHint} className={styles.hint}>
                {t("portal.access.userIdHint")}
              </p>
              <select
                {...controlProps(wizard, "reportUserId", userHint)}
                className={styles.input}
                aria-required="true"
                value={values.reportUserId}
                onChange={(event) => set("reportUserId", event.target.value)}
              >
                <option value="">{t("portal.access.choosePerson")}</option>
                {reports.map((report) => (
                  <option key={report.id} value={report.id}>
                    {report.displayName}
                  </option>
                ))}
              </select>
              <ErrorText wizard={wizard} field="reportUserId" />
            </div>
          )}
        </fieldset>
      )}

      {wizard.step === "entitlement" && !steps.includes("person") && (
        <p className={styles.hint}>{t("portal.access.forSelfOnly", { name: me.displayName })}</p>
      )}

      {wizard.step === "entitlement" && (
        <EntitlementPicker
          wizard={wizard}
          selected={values.entitlement}
          onSelect={(entitlement) => set("entitlement", entitlement)}
        />
      )}

      {wizard.step === "period" && (
        <div className={styles.row}>
          <div className={styles.field}>
            <label htmlFor={wizard.fieldId("startDate")} className={styles.label}>
              {fieldLabel("startDate")}
            </label>
            <input
              {...controlProps(wizard, "startDate")}
              className={styles.input}
              type="date"
              aria-required="true"
              value={values.startDate}
              onChange={(event) => set("startDate", event.target.value)}
            />
            <ErrorText wizard={wizard} field="startDate" />
          </div>
          <div className={styles.field}>
            <label htmlFor={wizard.fieldId("endDate")} className={styles.label}>
              {fieldLabel("endDate")}
            </label>
            <input
              {...controlProps(wizard, "endDate", endHint)}
              className={styles.input}
              type="date"
              aria-required={privileged ? "true" : undefined}
              value={values.endDate}
              onChange={(event) => set("endDate", event.target.value)}
            />
            <p id={endHint} className={styles.hint}>
              {privileged ? t("portal.access.endHintPrivileged") : t("portal.access.endHint")}
            </p>
            <ErrorText wizard={wizard} field="endDate" />
          </div>
        </div>
      )}

      {wizard.step === "justification" && (
        <FreeTextField
          wizard={wizard}
          field="justification"
          label={fieldLabel("justification")}
          hint={t("portal.access.justificationHint")}
          value={values.justification}
          onChange={(value) => set("justification", value)}
        />
      )}

      {wizard.step === "review" && (
        <>
          <ReviewList
            wizard={wizard}
            stepName={(step) => t(`portal.access.step.${step}`)}
            items={[
              {
                id: "for",
                label: fieldLabel("forWhom"),
                value:
                  values.forWhom === "self"
                    ? t("portal.access.forSelf", { name: me.displayName })
                    : (reports.find((report) => report.id === forUserId(values, me.id))
                        ?.displayName ??
                      t("portal.access.forUser", { id: forUserId(values, me.id) })),
                ...(steps.includes("person") ? { step: "person" as const } : {}),
              },
              {
                id: "entitlement",
                label: fieldLabel("entitlement"),
                value: values.entitlement?.name ?? "",
                step: "entitlement",
              },
              {
                id: "period",
                label: t("portal.access.review.period"),
                value:
                  values.endDate === ""
                    ? t("portal.access.review.fromUntilRevoked", {
                        start: formatDateTime(`${values.startDate}T12:00:00`, "date"),
                      })
                    : t("portal.access.review.fromTo", {
                        start: formatDateTime(`${values.startDate}T12:00:00`, "date"),
                        end: formatDateTime(`${values.endDate}T12:00:00`, "date"),
                      }),
                step: "period",
              },
              {
                id: "justification",
                label: fieldLabel("justification"),
                value: <span className={styles.freeText}>{values.justification}</span>,
                step: "justification",
              },
            ]}
          />
          {values.entitlement !== null && (
            <SodPreview entitlement={values.entitlement} headingLevel={4} />
          )}
          <p className={styles.hint}>{t("portal.access.approvalHint")}</p>
        </>
      )}
    </WizardFrame>
  );
}

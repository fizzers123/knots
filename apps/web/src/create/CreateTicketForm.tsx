import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Classification, Priority } from "@vibesoar/contracts-ts";
import { Link, useNavigate } from "@tanstack/react-router";
import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from "react";

import { useT } from "../i18n";
import { routePaths } from "../shell/paths";
import { bevelSunken } from "../styles/classes";
import { Button, buttonClassName, PageHeader, Window } from "../ui";
import { DUE_DATE_TYPES, EXCEPTION_MAX_MONTHS, type TicketTypeName } from "./creatable";
import styles from "./Create.module.css";
import { useCreateCrumbs } from "./crumbs";
import { DescriptionField } from "./DescriptionField";
import {
  EMPTY_VALUES,
  latestExpiry,
  localDate,
  submitErrorKey,
  TITLE_MAX,
  validate,
  type ClassificationName,
  type Field,
  type FieldErrors,
  type FormValues,
  type Priority as PriorityName,
} from "./form";
import { postTicket, servicesQueryOptions, teamsQueryOptions } from "./queries";

const PRIORITIES = Object.values(Priority);
const CLASSIFICATIONS = Object.values(Classification);

export interface CreateTicketFormProps {
  type: TicketTypeName;
  /** The caller's teams (`groupIds` of `GET /me`); the first one is preselected. */
  myGroupIds: readonly string[];
}

function Label({
  htmlFor,
  children,
  required,
}: {
  htmlFor: string;
  children: ReactNode;
  required?: boolean;
}) {
  const t = useT();
  return (
    <label htmlFor={htmlFor} className={styles.label}>
      {children}
      {required === true && <span className={styles.required}> {t("create.form.required")}</span>}
    </label>
  );
}

function ErrorText({ id, errors, field }: { id: string; errors: FieldErrors; field: Field }) {
  const t = useT();
  const error = errors[field];
  if (error === undefined) return null;
  return (
    <p id={id} className={styles.fieldError}>
      {t(error.key, error.params)}
    </p>
  );
}

function ServicesField({
  baseId,
  selected,
  onChange,
}: {
  baseId: string;
  selected: readonly string[];
  onChange: (ids: string[]) => void;
}) {
  const t = useT();
  const services = useQuery(servicesQueryOptions);
  const hintId = `${baseId}-services-hint`;
  const toggle = (id: string, on: boolean) =>
    onChange(on ? [...selected, id] : selected.filter((value) => value !== id));
  return (
    <fieldset className={styles.fieldset} aria-describedby={hintId}>
      <legend className={styles.label}>{t("create.form.servicesLabel")}</legend>
      <p id={hintId} className={styles.hint}>
        {t("create.form.servicesHint")}
      </p>
      {services.isPending ? (
        <p className={styles.hint} role="status">
          {t("create.form.servicesLoading")}
        </p>
      ) : services.isError ? (
        <p className={styles.hint}>{t("create.form.servicesError")}</p>
      ) : services.data.items.length === 0 ? (
        <p className={styles.hint}>{t("create.form.servicesEmpty")}</p>
      ) : (
        <ul className={styles.checkboxes}>
          {services.data.items.map((service) => {
            const id = `${baseId}-service-${service.id}`;
            return (
              <li key={service.id} className={styles.checkbox}>
                <input
                  id={id}
                  type="checkbox"
                  checked={selected.includes(service.id)}
                  onChange={(event) => toggle(service.id, event.target.checked)}
                />
                <label htmlFor={id}>
                  {t("create.form.service", { name: service.name, id: service.id })}
                </label>
              </li>
            );
          })}
        </ul>
      )}
    </fieldset>
  );
}

/**
 * The manual creation form of one work item type (KN-021). Its fields are the ones
 * `createTicket` accepts for the type; values are checked with the contract's zod
 * schema first (form.ts) and the server's answer is shown without its raw message.
 */
export function CreateTicketForm({ type, myGroupIds }: CreateTicketFormProps) {
  const t = useT();
  const crumbs = useCreateCrumbs();
  const baseId = useId();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const teams = useQuery(teamsQueryOptions);
  const [values, setValues] = useState<FormValues>(EMPTY_VALUES);
  const [errors, setErrors] = useState<FieldErrors>({});
  const [showSummary, setShowSummary] = useState(false);
  const summaryRef = useRef<HTMLDivElement>(null);
  const now = new Date();
  const typeLabel = t(`create.type.${type}`);
  const withDue = DUE_DATE_TYPES.has(type);
  const isException = type === "security_exception";

  /** Until the user picks a team, the caller's own team (once the list is known) is chosen. */
  const [teamTouched, setTeamTouched] = useState(false);
  const defaultTeam = teams.data?.find((team) => myGroupIds.includes(team.id))?.id ?? "";
  const current: FormValues = teamTouched ? values : { ...values, assignmentGroupId: defaultTeam };

  useEffect(() => {
    if (showSummary) summaryRef.current?.focus();
  }, [showSummary, errors]);

  const create = useMutation({
    mutationFn: postTicket,
    onSuccess: async (ticket) => {
      await queryClient.invalidateQueries({ queryKey: ["queues"] });
      await navigate({ to: routePaths.ticket, params: { ticketId: ticket.id } });
    },
  });

  const set = <K extends keyof FormValues>(key: K, value: FormValues[K]) =>
    setValues((current) => ({ ...current, [key]: value }));

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (create.isPending) return;
    const result = validate(type, current, new Date());
    if (!result.ok) {
      setErrors(result.errors);
      setShowSummary(true);
      return;
    }
    setErrors({});
    setShowSummary(false);
    create.mutate(result.body);
  };

  const errorId = (field: Field) => `${baseId}-${field}-error`;
  const describedBy = (field: Field, ...ids: string[]) =>
    [...ids, errors[field] === undefined ? "" : errorId(field)].filter(Boolean).join(" ") ||
    undefined;
  const invalid = (field: Field) => (errors[field] === undefined ? undefined : true);
  const errorCount = Object.keys(errors).length;
  const fieldId = (name: string) => `${baseId}-${name}`;

  const title = t("create.form.title", { type: typeLabel });
  return (
    <>
      <PageHeader
        breadcrumbs={crumbs.form(title)}
        title={title}
        titleId={`${baseId}-h1`}
        description={t("create.form.intro")}
      />
      <form className={styles.form} onSubmit={onSubmit} noValidate aria-labelledby={`${baseId}-h1`}>
        {showSummary && errorCount > 0 && (
          <div ref={summaryRef} className={styles.summary} role="alert" tabIndex={-1}>
            {t("create.form.fixErrors", { count: errorCount })}
          </div>
        )}

        <Window id="create.details" title={t("create.form.details")} icon="summary" initiallyActive>
          <div className={styles.field}>
            <Label htmlFor={fieldId("title")} required>
              {t("create.form.titleLabel")}
            </Label>
            <input
              id={fieldId("title")}
              className={`${bevelSunken} ${styles.input}`}
              type="text"
              value={values.title}
              maxLength={TITLE_MAX}
              aria-required="true"
              aria-invalid={invalid("title")}
              aria-describedby={describedBy("title")}
              onChange={(event) => set("title", event.target.value)}
            />
            <ErrorText id={errorId("title")} errors={errors} field="title" />
          </div>

          <DescriptionField
            id={fieldId("description")}
            value={values.descriptionMd}
            onChange={(value) => set("descriptionMd", value)}
            {...(errors.descriptionMd === undefined ? {} : { errorId: errorId("descriptionMd") })}
          />
          <ErrorText id={errorId("descriptionMd")} errors={errors} field="descriptionMd" />

          <div className={styles.row}>
            <div className={styles.field}>
              <Label htmlFor={fieldId("priority")} required>
                {t("create.form.priorityLabel")}
              </Label>
              <select
                id={fieldId("priority")}
                className={`${bevelSunken} ${styles.input}`}
                value={values.priority}
                aria-required="true"
                aria-invalid={invalid("priority")}
                aria-describedby={describedBy("priority")}
                onChange={(event) => set("priority", event.target.value as PriorityName | "")}
              >
                <option value="">{t("create.form.priorityChoose")}</option>
                {PRIORITIES.map((priority) => (
                  <option key={priority} value={priority}>
                    {t(`create.priority.${priority}`)}
                  </option>
                ))}
              </select>
              <ErrorText id={errorId("priority")} errors={errors} field="priority" />
            </div>

            <div className={styles.field}>
              <Label htmlFor={fieldId("classification")}>
                {t("create.form.classificationLabel")}
              </Label>
              <select
                id={fieldId("classification")}
                className={`${bevelSunken} ${styles.input}`}
                value={values.classification}
                aria-describedby={fieldId("classification-hint")}
                onChange={(event) =>
                  set("classification", event.target.value as ClassificationName)
                }
              >
                {CLASSIFICATIONS.map((classification) => (
                  <option key={classification} value={classification}>
                    {t(`create.classification.${classification}`)}
                  </option>
                ))}
              </select>
              <p id={fieldId("classification-hint")} className={styles.hint}>
                {t("create.form.classificationHint")}
              </p>
            </div>
          </div>

          <div className={styles.row}>
            <div className={styles.field}>
              <Label htmlFor={fieldId("team")} required>
                {t("create.form.teamLabel")}
              </Label>
              <select
                id={fieldId("team")}
                className={`${bevelSunken} ${styles.input}`}
                value={current.assignmentGroupId}
                aria-required="true"
                aria-invalid={invalid("assignmentGroupId")}
                aria-describedby={describedBy("assignmentGroupId")}
                onChange={(event) => {
                  setTeamTouched(true);
                  set("assignmentGroupId", event.target.value);
                }}
              >
                <option value="">
                  {teams.isPending
                    ? t("create.form.teamsLoading")
                    : teams.isError
                      ? t("create.form.teamsError")
                      : t("create.form.teamChoose")}
                </option>
                {(teams.data ?? []).map((team) => (
                  <option key={team.id} value={team.id}>
                    {team.name}
                  </option>
                ))}
              </select>
              <ErrorText
                id={errorId("assignmentGroupId")}
                errors={errors}
                field="assignmentGroupId"
              />
            </div>

            {withDue && (
              <div className={styles.field}>
                <Label htmlFor={fieldId("due")} required={isException}>
                  {t(isException ? "create.form.expiryLabel" : "create.form.dueLabel")}
                </Label>
                <input
                  id={fieldId("due")}
                  className={`${bevelSunken} ${styles.input}`}
                  type="date"
                  value={values.dueDate}
                  min={localDate(now)}
                  {...(isException
                    ? { max: latestExpiry(now), "aria-required": "true" as const }
                    : {})}
                  aria-invalid={invalid("dueAt")}
                  aria-describedby={describedBy("dueAt", fieldId("due-hint"))}
                  onChange={(event) => set("dueDate", event.target.value)}
                />
                <p id={fieldId("due-hint")} className={styles.hint}>
                  {isException
                    ? t("create.form.expiryHint", { months: EXCEPTION_MAX_MONTHS })
                    : t("create.form.dueHint")}
                </p>
                <ErrorText id={errorId("dueAt")} errors={errors} field="dueAt" />
              </div>
            )}
          </div>

          <ServicesField
            baseId={baseId}
            selected={values.serviceIds}
            onChange={(ids) => set("serviceIds", ids)}
          />

          {create.isError && (
            <p className={styles.submitError} role="alert">
              {t(submitErrorKey(create.error))}
            </p>
          )}

          <div className={styles.actions}>
            <Button type="submit" variant="primary" disabled={create.isPending}>
              {create.isPending
                ? t("create.form.submitting")
                : t("create.form.submit", { type: typeLabel })}
            </Button>
            <Link to={routePaths.create} className={buttonClassName()}>
              {t("create.form.cancel")}
            </Link>
          </div>
        </Window>
      </form>
    </>
  );
}

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from "react";

import { useT, type Translate } from "../i18n";
import { ApiError } from "../shell/api";
import styles from "./Actions.module.css";
import { Heading, type HeadingLevel, nextLevel } from "./Heading";
import { optionLabel, paramHelp, paramLabel } from "./labels";
import {
  buildParams,
  countListedTargets,
  initialValues,
  parseParamsSchema,
  type FieldError,
  type FieldValues,
  type ParamField,
} from "./params";
import { exceedsBlastRadius, needsApproval, needsConfirmation, newIdempotencyKey } from "./policy";
import {
  actionKeys,
  actionRunQueryOptions,
  connectorsQueryOptions,
  submitActionRun,
  type ActionDefinition,
  type ActionParams,
  type ActionRun,
  type ActionTarget,
} from "./queries";
import { RiskBadge } from "./RiskBadge";

interface ActionRunnerProps {
  id: string;
  action: ActionDefinition;
  ticketId: string;
  preset: ActionParams;
  headingLevel: HeadingLevel;
  onClose: () => void;
  /** Why the action was suggested, shown under the title. */
  reason?: string | undefined;
  /** Id for the title, so a dialog around the runner can be labelled by it. */
  titleId?: string | undefined;
}

/** The connector's product name ("Microsoft Defender for Endpoint"), or its id. */
function useConnectorName(connectorId: string | null | undefined): string | undefined {
  const connectors = useQuery(connectorsQueryOptions);
  if (connectorId === null || connectorId === undefined) return undefined;
  return connectors.data?.find((connector) => connector.id === connectorId)?.product ?? connectorId;
}

interface Preview {
  run: ActionRun;
  paramsKey: string;
}

/** A dry run is accepted at once and executed by the worker; these states are final. */
const FINISHED: ReadonlySet<ActionRun["status"]> = new Set([
  "succeeded",
  "failed",
  "rejected",
  "cancelled",
]);
const DRY_RUN_POLL_MS = 1000;

function errorKey(error: unknown): string {
  if (error instanceof ApiError && error.kind === "http") {
    if (error.status === 403) return "actions.error.forbidden";
    if (error.status === 409) return "actions.error.conflict";
  }
  return "actions.error.run";
}

/**
 * One action run, step by step (NFR-16):
 * parameters -> dry-run preview (targets) -> confirmation -> run or approval request.
 * High and critical actions need a fresh dry run of exactly the current params and a
 * ticked confirmation; changing any param invalidates both. Four-eyes actions are sent
 * the same way, but the server parks them in `waiting_for_approval`.
 *
 * The connector answers the dry run asynchronously: it is polled until it is final, and
 * only a dry run that succeeded at the connector unlocks the run (NFR-16). The reason the
 * final button is blocked, if it is, is shown next to it.
 */
export function ActionRunner({
  id,
  action,
  ticketId,
  preset,
  headingLevel,
  onClose,
  reason,
  titleId,
}: ActionRunnerProps) {
  const t = useT();
  const connectorName = useConnectorName(action.connectorId);
  const queryClient = useQueryClient();
  const baseId = useId();
  const headingRef = useRef<HTMLHeadingElement>(null);
  const resultRef = useRef<HTMLParagraphElement>(null);

  const schema = useMemo(() => parseParamsSchema(action.paramsSchema), [action.paramsSchema]);
  const [values, setValues] = useState<FieldValues>(() => initialValues(schema.fields, preset));
  const [showErrors, setShowErrors] = useState(false);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [attempt, setAttempt] = useState<{ key: string; paramsKey: string } | null>(null);
  const [result, setResult] = useState<ActionRun | null>(null);

  const built = buildParams(schema.fields, values);
  const paramsKey = built.ok ? JSON.stringify(built.params) : null;
  const previewId = preview?.run.id;
  const polled = useQuery({
    ...actionRunQueryOptions(previewId ?? ""),
    enabled: previewId !== undefined && preview !== null && !FINISHED.has(preview.run.status),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status !== undefined && FINISHED.has(status) ? false : DRY_RUN_POLL_MS;
    },
  });
  const previewRun =
    preview === null
      ? null
      : polled.data !== undefined && polled.data.id === preview.run.id
        ? polled.data
        : preview.run;
  const previewStatus = previewRun?.status;
  const previewFinished = previewStatus !== undefined && FINISHED.has(previewStatus);
  const previewSucceeded = previewStatus === "succeeded";
  const previewFresh = preview !== null && preview.paramsKey === paramsKey;
  const previewTargets = previewFresh ? (previewRun?.targets ?? []) : [];
  const targetDetails = new Map(
    (previewRun?.targetDetails ?? []).map((detail) => [detail.entityId, detail]),
  );
  const targetCount = previewFresh
    ? previewTargets.length
    : countListedTargets(schema.fields, values);
  const highRisk = needsConfirmation(action.riskClass);
  const fourEyes = needsApproval(action, targetCount);
  const overLimit = exceedsBlastRadius(action, targetCount);

  useEffect(() => {
    headingRef.current?.focus();
  }, []);
  useEffect(() => {
    if (result !== null) resultRef.current?.focus();
  }, [result]);

  const dryRun = useMutation({
    mutationFn: (params: ActionParams) =>
      submitActionRun({
        ticketId,
        actionId: action.id,
        params,
        dryRun: true,
        idempotencyKey: newIdempotencyKey(),
      }),
  });

  const run = useMutation({
    mutationFn: ({ params, key }: { params: ActionParams; key: string }) =>
      submitActionRun({
        ticketId,
        actionId: action.id,
        params,
        dryRun: false,
        idempotencyKey: key,
      }),
    onSuccess: (created) => {
      setResult(created);
      void queryClient.invalidateQueries({ queryKey: actionKeys.runs(ticketId) });
      void queryClient.invalidateQueries({ queryKey: actionKeys.approvals });
    },
  });

  function update(name: string, value: string | boolean) {
    setValues((current) => ({ ...current, [name]: value }));
    setConfirmed(false);
  }

  function startPreview() {
    setShowErrors(true);
    if (!built.ok || paramsKey === null) return;
    const key = paramsKey;
    setConfirmed(false);
    dryRun.mutate(built.params, {
      onSuccess: (previewRun) => setPreview({ run: previewRun, paramsKey: key }),
    });
  }

  let whyBlocked: string | null = null;
  if (!schema.supported) whyBlocked = "actions.runner.paramsUnsupported";
  else if (highRisk && !action.supportsDryRun) whyBlocked = "actions.preview.unavailable";
  else if (highRisk && preview !== null && !previewFresh) whyBlocked = "actions.preview.stale";
  else if (highRisk && !previewFresh) whyBlocked = "actions.preview.required";
  else if (previewFresh && !previewFinished) whyBlocked = "actions.preview.waiting";
  else if (previewFresh && !previewSucceeded) whyBlocked = "actions.preview.failed";
  else if (highRisk && previewTargets.length === 0) whyBlocked = "actions.preview.none";
  else if (highRisk && !confirmed) whyBlocked = "actions.confirm.required";

  function submit() {
    setShowErrors(true);
    if (whyBlocked !== null || !built.ok || paramsKey === null || run.isPending) return;
    const isRetryOfSameParams = attempt?.paramsKey === paramsKey;
    const key = isRetryOfSameParams ? attempt.key : newIdempotencyKey();
    setAttempt({ key, paramsKey });
    run.mutate({ params: built.params, key });
  }

  function onKeyDown(event: KeyboardEvent<HTMLElement>) {
    if (event.key === "Escape" && !run.isPending) {
      event.stopPropagation();
      onClose();
    }
  }

  const headingId = titleId ?? `${baseId}-title`;
  const hintId = `${baseId}-hint`;
  const fieldErrors: Record<string, FieldError> = showErrors && !built.ok ? built.errors : {};

  return (
    <section id={id} className={styles.runner} aria-labelledby={headingId} onKeyDown={onKeyDown}>
      <div className={styles.runnerHeader}>
        <Heading
          level={headingLevel}
          id={headingId}
          tabIndex={-1}
          ref={headingRef}
          className={styles.runnerTitle}
        >
          {t("actions.runner.title", { action: action.title })}
        </Heading>
        <RiskBadge riskClass={action.riskClass} />
      </div>
      {reason === undefined ? null : (
        <p className={styles.reason}>{t("actions.runner.reason", { reason })}</p>
      )}
      <p className={styles.muted}>
        {connectorName === undefined
          ? t("actions.runner.builtin", { provider: t(`capability.simple.${action.capability}`) })
          : t("actions.runner.connector", { connector: connectorName })}{" "}
        {action.blastRadiusLimit === null || action.blastRadiusLimit === undefined
          ? null
          : t("actions.runner.blastRadius", { limit: action.blastRadiusLimit })}
      </p>

      {result !== null ? (
        <div className={styles.result}>
          <p ref={resultRef} tabIndex={-1} role="status" className={styles.resultText}>
            {t(`actions.result.${result.status}`)}
          </p>
          <button type="button" className={styles.secondary} onClick={onClose}>
            {t("actions.runner.close")}
          </button>
        </div>
      ) : (
        <form
          noValidate
          className={styles.form}
          onSubmit={(event) => {
            event.preventDefault();
            submit();
          }}
        >
          {highRisk ? <p className={styles.notice}>{t("actions.runner.highRisk")}</p> : null}
          {fourEyes ? <p className={styles.notice}>{t("actions.runner.fourEyes")}</p> : null}

          {schema.fields.map((field) => (
            <ParamInput
              key={field.name}
              actionId={action.id}
              field={field}
              id={`${baseId}-${field.name}`}
              value={values[field.name] ?? ""}
              error={fieldErrors[field.name]}
              onChange={(value) => update(field.name, value)}
            />
          ))}

          {action.supportsDryRun && schema.supported ? (
            <div className={styles.preview}>
              <button
                type="button"
                className={styles.secondary}
                onClick={startPreview}
                disabled={dryRun.isPending}
              >
                {preview === null ? t("actions.preview.button") : t("actions.preview.again")}
              </button>
              <div role="status" className={styles.previewStatus}>
                {dryRun.isPending ? (
                  <p className={styles.muted}>{t("actions.preview.running")}</p>
                ) : dryRun.isError ? (
                  <p className={styles.error}>{t("actions.preview.error")}</p>
                ) : null}
              </div>
              {preview !== null && !dryRun.isPending ? (
                <section className={styles.previewBox} aria-labelledby={`${baseId}-preview`}>
                  <Heading
                    level={nextLevel(headingLevel)}
                    id={`${baseId}-preview`}
                    className={styles.previewTitle}
                  >
                    {t("actions.preview.title")}
                  </Heading>
                  {!previewFresh ? (
                    <p className={styles.notice}>{t("actions.preview.stale")}</p>
                  ) : previewFinished && !previewSucceeded ? (
                    <p className={styles.error} role="alert">
                      {t("actions.preview.failed")}
                    </p>
                  ) : previewTargets.length === 0 ? (
                    <p className={styles.muted}>{t("actions.preview.none")}</p>
                  ) : (
                    <>
                      <p>{t("actions.preview.targets", { count: previewTargets.length })}</p>
                      <ul className={styles.targets}>
                        {previewTargets.map((target) => (
                          <TargetItem
                            key={target}
                            entityId={target}
                            detail={targetDetails.get(target)}
                          />
                        ))}
                      </ul>
                    </>
                  )}
                  {previewFresh &&
                  overLimit &&
                  action.blastRadiusLimit !== null &&
                  action.blastRadiusLimit !== undefined ? (
                    <p className={styles.notice}>
                      {t("actions.preview.overLimit", {
                        count: previewTargets.length,
                        limit: action.blastRadiusLimit,
                      })}
                    </p>
                  ) : null}
                </section>
              ) : null}
            </div>
          ) : null}

          {highRisk && previewFresh && previewSucceeded && previewTargets.length > 0 ? (
            <div className={styles.check}>
              <input
                id={`${baseId}-confirm`}
                type="checkbox"
                checked={confirmed}
                onChange={(event) => setConfirmed(event.target.checked)}
              />
              <label htmlFor={`${baseId}-confirm`}>
                {t("actions.confirm.label", { count: previewTargets.length })}
              </label>
            </div>
          ) : null}

          {run.isError ? (
            <p className={styles.error} role="alert">
              {t(errorKey(run.error))}
            </p>
          ) : null}

          <div className={styles.buttons}>
            <button
              type="submit"
              className={highRisk ? styles.danger : styles.primary}
              disabled={whyBlocked !== null || run.isPending}
              aria-describedby={whyBlocked !== null ? hintId : undefined}
            >
              {run.isPending
                ? t("actions.submit.sending")
                : fourEyes
                  ? t("actions.submit.request")
                  : t("actions.submit.run")}
            </button>
            <button
              type="button"
              className={styles.secondary}
              onClick={onClose}
              disabled={run.isPending}
            >
              {t("actions.runner.cancel")}
            </button>
          </div>
          {whyBlocked !== null ? (
            <p id={hintId} className={styles.muted}>
              {t(whyBlocked)}
            </p>
          ) : null}
        </form>
      )}
    </section>
  );
}

/** One dry-run target: its name and owner when the API resolved them, and always the id. */
export function TargetItem({
  entityId,
  detail,
}: {
  entityId: string;
  detail: ActionTarget | undefined;
}) {
  const t = useT();
  const label = detail?.label ?? undefined;
  const owner = detail?.ownerName ?? undefined;
  return (
    <li className={styles.target}>
      {label === undefined ? null : <span className={styles.targetLabel}>{label}</span>}
      {owner === undefined ? null : (
        <span className={styles.targetOwner}>{ownerText(t, detail?.kind, owner)}</span>
      )}
      <code>{entityId}</code>
    </li>
  );
}

function ownerText(t: Translate, kind: string | undefined, name: string): string {
  return kind === "mail"
    ? t("actions.preview.owner.mail", { name })
    : t("actions.preview.owner.other", { name });
}

interface ParamInputProps {
  actionId: string;
  field: ParamField;
  id: string;
  value: string | boolean;
  error: FieldError | undefined;
  onChange: (value: string | boolean) => void;
}

/**
 * One parameter's label and control. Required fields carry `required`; the "optional"
 * mark only flags the others visually. A select offers an empty choice only where nothing
 * is chosen yet or "not set" is allowed.
 */
function ParamInput({ actionId, field, id, value, error, onChange }: ParamInputProps) {
  const t = useT();
  const errorId = `${id}-error`;
  const hintId = `${id}-hint`;
  const label = paramLabel(t, actionId, field);
  const help =
    paramHelp(t, actionId, field) ??
    (field.kind === "string_list" ? t("actions.field.listHint") : undefined);
  if (field.kind === "boolean") {
    return (
      <div className={styles.check}>
        <input
          id={id}
          type="checkbox"
          checked={value === true}
          {...(help === undefined ? {} : { "aria-describedby": hintId })}
          onChange={(e) => onChange(e.target.checked)}
        />
        <label htmlFor={id}>{label}</label>
        {help === undefined ? null : (
          <p id={hintId} className={styles.hint}>
            {help}
          </p>
        )}
      </div>
    );
  }
  const describedBy = [help !== undefined ? hintId : null, error !== undefined ? errorId : null]
    .filter((part) => part !== null)
    .join(" ");
  const common = {
    id,
    className: styles.input,
    value: typeof value === "string" ? value : "",
    required: field.required,
    "aria-invalid": error !== undefined,
    ...(describedBy === "" ? {} : { "aria-describedby": describedBy }),
  };
  return (
    <div className={styles.field}>
      <div className={styles.labelRow}>
        <label htmlFor={id} className={styles.label}>
          {label}
        </label>
        {field.required ? null : (
          <span className={styles.optional} aria-hidden="true">
            {t("actions.field.optional")}
          </span>
        )}
      </div>
      {field.kind === "string_list" ? (
        <textarea
          {...common}
          rows={3}
          spellCheck={false}
          onChange={(e) => onChange(e.target.value)}
        />
      ) : field.kind === "enum" ? (
        <select {...common} onChange={(e) => onChange(e.target.value)}>
          {field.required && field.defaultValue === undefined ? (
            <option value="" disabled>
              {t("actions.field.choose")}
            </option>
          ) : field.required ? null : (
            <option value="">{t("actions.field.notSet")}</option>
          )}
          {(field.options ?? []).map((option) => (
            <option key={option} value={option}>
              {optionLabel(t, field, option)}
            </option>
          ))}
        </select>
      ) : (
        <input
          {...common}
          type="text"
          inputMode={
            field.kind === "string" ? "text" : field.kind === "integer" ? "numeric" : "decimal"
          }
          onChange={(e) => onChange(e.target.value)}
        />
      )}
      {help === undefined ? null : (
        <p id={hintId} className={styles.hint}>
          {help}
        </p>
      )}
      {error !== undefined ? (
        <p id={errorId} className={styles.error}>
          {t(`actions.field.error.${error}`)}
        </p>
      ) : null}
    </div>
  );
}

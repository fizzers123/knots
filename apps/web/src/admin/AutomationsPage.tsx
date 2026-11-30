import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { schemas, type AutomationRunStatus } from "@vibesoar/contracts-ts";
import { useId, useState, type FormEvent } from "react";

import { DateTime, formatDateTime } from "../findings/shared";
import { allows } from "../home/policy";
import { meQueryOptions } from "../home/queries";
import { useLocale, useT, type Translate } from "../i18n";
import { ApiError } from "../shell/api";
import { routePaths } from "../shell/paths";
import { AutomationScenarios } from "./AutomationScenarios";
import { CanaryPanel } from "./CanaryHealth";
import { enableStep, mayManageAutomations, maySeeAutomations, needsFourEyes } from "./access";
import type { EnableStep } from "./access";
import styles from "./Admin.module.css";
import {
  automationRulesQueryOptions,
  automationRunsQueryOptions,
  useToggleAutomation,
  type AutomationConditionData,
  type AutomationRuleData,
  type AutomationTriggerData,
  type ToggleKind,
} from "./api";
import { LoadFailed, NoAccess, Pending } from "./parts";

const RUN_BADGE: Readonly<Record<AutomationRunStatus, string | undefined>> = {
  started: styles.badgeNeutral,
  skipped: styles.badgeWarning,
  succeeded: styles.badgeSuccess,
  failed: styles.badgeDanger,
};

const REASON_MAX = 2000;

function typesLabel(types: readonly string[] | undefined, t: Translate): string {
  if (types === undefined || types.length === 0) return t("admin.trigger.anyType");
  return types.map((type) => t(`admin.ticketType.${type}`)).join(", ");
}

export function triggerLabel(trigger: AutomationTriggerData, t: Translate): string {
  switch (trigger.kind) {
    case "signal_received":
      return t("admin.trigger.signal_received", {
        signalKind:
          trigger.signalKind == null
            ? t("admin.signalKind.any")
            : t(`admin.signalKind.${trigger.signalKind}`),
      });
    case "ticket_created":
      return t("admin.trigger.ticket_created", { types: typesLabel(trigger.ticketTypes, t) });
    case "state_changed":
      return t("admin.trigger.state_changed", {
        state: trigger.toState ?? "",
        types: typesLabel(trigger.ticketTypes, t),
      });
  }
}

export function conditionLabel(condition: AutomationConditionData, t: Translate): string {
  const values = Array.isArray(condition.value) ? condition.value : [condition.value];
  const shown = values.map((value) =>
    condition.field === "ticketType" ? t(`admin.ticketType.${value}`) : value,
  );
  return t(`admin.condition.op.${condition.op}`, {
    field: t(`admin.condition.field.${condition.field}`),
    value: shown.join(", "),
  });
}

/** Catalog key of the message for a refused or failed enable or disable. */
export function toggleErrorKey(error: unknown): string {
  if (!(error instanceof ApiError)) return "admin.toggle.error.failed";
  if (error.code === "second_person_required") return "admin.toggle.error.secondPerson";
  if (error.code === "already_enabled") return "admin.toggle.error.alreadyEnabled";
  if (error.status === 422) return "admin.toggle.error.reason";
  if (error.status === 403) return "admin.toggle.error.forbidden";
  if (error.status === 409) return "admin.toggle.error.conflict";
  return "admin.toggle.error.failed";
}

/**
 * Automation rules (/admin/automations, KN-023): each rule's trigger, conditions,
 * response playbook, highest action risk and enabled state, the four-eyes enable flow
 * and its recent runs. SOC leads manage rules; platform admins read them.
 */
export function AutomationsPage() {
  const t = useT();
  const me = useQuery(meQueryOptions);
  const user = me.data?.user;
  const roles = user?.roles;

  return (
    <div className={styles.page}>
      <h1 className={styles.h1}>{t("admin.automations.title")}</h1>
      <p className={styles.muted}>{t("admin.automations.intro")}</p>
      {me.isPending ? <Pending /> : null}
      {me.isError ? (
        <LoadFailed message={t("admin.automations.loadError")} onRetry={() => void me.refetch()} />
      ) : null}
      {roles !== undefined && !maySeeAutomations(roles) ? (
        <NoAccess message={t("admin.noAccess.automations")} />
      ) : null}
      {user !== undefined && maySeeAutomations(user.roles) ? (
        <CanaryPanel roles={user.roles} subject="automation" />
      ) : null}
      {user !== undefined && maySeeAutomations(user.roles) ? (
        <RuleList
          userId={user.id}
          manage={mayManageAutomations(user.roles)}
          readsTickets={allows(user.roles, "ticket.read")}
        />
      ) : null}
    </div>
  );
}

interface Viewer {
  userId: string;
  manage: boolean;
  /** Work items in runs are links only for roles that read work items. */
  readsTickets: boolean;
}

function RuleList(viewer: Viewer) {
  const t = useT();
  const rules = useQuery(automationRulesQueryOptions);
  return (
    <>
      {viewer.manage ? null : <p className={styles.notice}>{t("admin.automations.readOnly")}</p>}
      {rules.isPending ? <Pending /> : null}
      {rules.isError ? (
        rules.error instanceof ApiError && rules.error.status === 403 ? (
          <NoAccess message={t("admin.noAccess.automations")} />
        ) : (
          <LoadFailed
            message={t("admin.automations.loadError")}
            onRetry={() => void rules.refetch()}
          />
        )
      ) : null}
      {rules.data !== undefined && rules.data.length === 0 ? (
        <p className={styles.notice}>{t("admin.automations.empty")}</p>
      ) : null}
      {rules.data !== undefined && rules.data.length > 0 ? (
        <ul className={styles.cards}>
          {rules.data.map((rule) => (
            <li key={rule.id}>
              <RuleCard rule={rule} {...viewer} />
            </li>
          ))}
        </ul>
      ) : null}
    </>
  );
}

function RuleCard({ rule, userId, manage, readsTickets }: Viewer & { rule: AutomationRuleData }) {
  const t = useT();
  const locale = useLocale();
  const titleId = useId();
  const step = enableStep(rule, userId);
  const conditions = rule.conditions ?? [];
  const requester = rule.enableRequestedBy ?? null;

  return (
    <article className={styles.card} aria-labelledby={titleId} data-rule={rule.id}>
      <div className={styles.cardHeader}>
        <h2 id={titleId} className={styles.h2}>
          {rule.name}
        </h2>
        <div className={styles.badges}>
          <span className={rule.enabled ? styles.badgeSuccess : styles.badgeNeutral}>
            {t(rule.enabled ? "admin.rule.enabled" : "admin.rule.disabled")}
          </span>
          {needsFourEyes(rule) ? (
            <span className={styles.badgeWarning}>{t("admin.rule.fourEyes")}</span>
          ) : null}
        </div>
      </div>
      {rule.description !== undefined && rule.description !== "" ? (
        <p className={styles.muted}>{rule.description}</p>
      ) : null}
      <dl className={styles.facts}>
        <dt>{t("admin.rule.trigger")}</dt>
        <dd>{triggerLabel(rule.trigger, t)}</dd>
        <dt>{t("admin.rule.conditions")}</dt>
        <dd>
          {conditions.length === 0 ? (
            <span className={styles.muted}>{t("admin.rule.noConditions")}</span>
          ) : (
            <ul className={styles.list}>
              {conditions.map((condition, index) => (
                <li key={`${condition.field}-${String(index)}`}>{conditionLabel(condition, t)}</li>
              ))}
            </ul>
          )}
        </dd>
        <dt>{t("admin.rule.playbook")}</dt>
        <dd className={styles.mono}>{rule.playbookId}</dd>
        <dt>{t("admin.rule.maxRisk")}</dt>
        <dd>
          {rule.maxRiskClass == null
            ? t("admin.rule.noActions")
            : t(`admin.risk.${rule.maxRiskClass}`)}
        </dd>
      </dl>
      {rule.enabled && rule.enabledBy != null && rule.enabledAt != null ? (
        <p className={styles.muted}>
          {t("admin.rule.enabledBy", {
            user: rule.enabledBy,
            time: formatDateTime(rule.enabledAt, locale),
          })}
          {requester !== null && rule.enableRequestedAt != null ? (
            <>
              {" · "}
              {t("admin.rule.requestedBy", {
                user: requester,
                time: formatDateTime(rule.enableRequestedAt, locale),
              })}
            </>
          ) : null}
        </p>
      ) : null}
      {!rule.enabled && requester !== null ? (
        <p className={styles.notice} data-testid="enable-request">
          {t("admin.rule.waiting", { user: requester })}{" "}
          {rule.enableRequestedAt != null ? (
            <span className={styles.muted}>
              <DateTime iso={rule.enableRequestedAt} />
            </span>
          ) : null}
        </p>
      ) : null}
      {!rule.enabled && requester === null && needsFourEyes(rule) ? (
        <p className={styles.muted}>{t("admin.rule.needsTwo")}</p>
      ) : null}
      {manage ? <Toggle rule={rule} step={step} /> : null}
      <AutomationScenarios ruleId={rule.id} />
      <Runs rule={rule} readsTickets={readsTickets} />
    </article>
  );
}

const BUTTON_KEY: Readonly<Record<EnableStep, string>> = {
  on: "admin.toggle.disable",
  enable: "admin.toggle.enable",
  request: "admin.toggle.request",
  approve: "admin.toggle.approve",
  own_request: "admin.toggle.approve",
};

const CONFIRM_KEY: Readonly<Record<EnableStep, string>> = {
  on: "admin.toggle.confirm.disable",
  enable: "admin.toggle.confirm.enable",
  request: "admin.toggle.confirm.request",
  approve: "admin.toggle.confirm.approve",
  own_request: "admin.toggle.confirm.approve",
};

function Toggle({ rule, step }: { rule: AutomationRuleData; step: EnableStep }) {
  const t = useT();
  const baseId = useId();
  const reasonId = `${baseId}-reason`;
  const errorId = `${baseId}-error`;
  const ownId = `${baseId}-own`;
  const toggle = useToggleAutomation();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [invalid, setInvalid] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; key: string } | null>(null);
  const kind: ToggleKind = step === "on" ? "disable" : "enable";
  const own = step === "own_request";

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setResult(null);
    const body = { reason: reason.trim() };
    const schema =
      kind === "enable" ? schemas.EnableAutomationRuleBody : schemas.DisableAutomationRuleBody;
    if (body.reason.length > REASON_MAX || !schema.safeParse(body).success) {
      setInvalid(true);
      return;
    }
    setInvalid(false);
    try {
      const updated = await toggle.mutateAsync({ ruleId: rule.id, kind, reason: body.reason });
      setOpen(false);
      setReason("");
      setResult({
        ok: true,
        key:
          kind === "disable"
            ? "admin.toggle.done.disabled"
            : updated.enabled
              ? "admin.toggle.done.enabled"
              : "admin.toggle.done.requested",
      });
    } catch (error: unknown) {
      setResult({ ok: false, key: toggleErrorKey(error) });
    }
  };

  return (
    <div>
      {result !== null ? (
        <p
          role={result.ok ? "status" : "alert"}
          className={result.ok ? styles.success : styles.error}
        >
          {t(result.key)}
        </p>
      ) : null}
      {open ? (
        <form className={styles.form} onSubmit={(event) => void submit(event)} noValidate>
          <label className={styles.label} htmlFor={reasonId}>
            {t("admin.toggle.reason")}
          </label>
          <textarea
            id={reasonId}
            className={styles.textarea}
            rows={3}
            maxLength={REASON_MAX}
            value={reason}
            aria-invalid={invalid}
            {...(invalid ? { "aria-describedby": errorId } : {})}
            onChange={(event) => setReason(event.target.value)}
          />
          {invalid ? (
            <p id={errorId} className={styles.error}>
              {t("admin.toggle.error.reason")}
            </p>
          ) : null}
          <div className={styles.actions}>
            <button type="submit" className={styles.primary} disabled={toggle.isPending}>
              {toggle.isPending ? t("admin.toggle.saving") : t(CONFIRM_KEY[step])}
            </button>
            <button
              type="button"
              className={styles.button}
              onClick={() => {
                setOpen(false);
                setInvalid(false);
              }}
            >
              {t("admin.toggle.cancel")}
            </button>
          </div>
        </form>
      ) : (
        <div className={styles.actions}>
          <button
            type="button"
            className={step === "on" ? styles.button : styles.primary}
            disabled={own}
            {...(own ? { "aria-describedby": ownId } : {})}
            onClick={() => {
              setResult(null);
              setOpen(true);
            }}
          >
            {t(BUTTON_KEY[step])}
          </button>
          {own ? (
            <p id={ownId} className={styles.muted}>
              {t("admin.rule.ownRequest")}
            </p>
          ) : null}
        </div>
      )}
    </div>
  );
}

function Runs({ rule, readsTickets }: { rule: AutomationRuleData; readsTickets: boolean }) {
  const t = useT();
  const titleId = useId();
  const runs = useQuery(automationRunsQueryOptions(rule.id));
  return (
    <section aria-labelledby={titleId}>
      <h3 id={titleId} className={styles.h3}>
        {t("admin.runs.title")}
      </h3>
      {runs.isPending ? <Pending /> : null}
      {runs.isError ? (
        <LoadFailed message={t("admin.runs.loadError")} onRetry={() => void runs.refetch()} />
      ) : null}
      {runs.data !== undefined && runs.data.items.length === 0 ? (
        <p className={styles.muted}>{t("admin.runs.empty")}</p>
      ) : null}
      {runs.data !== undefined && runs.data.items.length > 0 ? (
        <div className={styles.tableWrap}>
          <table className={styles.table}>
            <caption>{t("admin.runs.caption", { rule: rule.name })}</caption>
            <thead>
              <tr>
                <th scope="col">{t("admin.runs.column.time")}</th>
                <th scope="col">{t("admin.runs.column.trigger")}</th>
                <th scope="col">{t("admin.runs.column.ticket")}</th>
                <th scope="col">{t("admin.runs.column.outcome")}</th>
                <th scope="col">{t("admin.runs.column.message")}</th>
              </tr>
            </thead>
            <tbody>
              {runs.data.items.map((run) => (
                <tr key={run.id}>
                  <td>
                    <DateTime iso={run.triggeredAt} />
                  </td>
                  <td className={styles.mono}>{run.triggerRef}</td>
                  <td>
                    {run.ticketId == null ? (
                      <span className={styles.muted}>{t("admin.runs.none")}</span>
                    ) : readsTickets ? (
                      <Link
                        to={routePaths.ticket}
                        params={{ ticketId: run.ticketId }}
                        className={styles.mono}
                      >
                        {run.ticketId}
                      </Link>
                    ) : (
                      <span className={styles.mono}>{run.ticketId}</span>
                    )}
                  </td>
                  <td>
                    <span className={RUN_BADGE[run.status]}>
                      {t(`admin.runs.status.${run.status}`)}
                    </span>
                  </td>
                  <td>{run.message ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </section>
  );
}

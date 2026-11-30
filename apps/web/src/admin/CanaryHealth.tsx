import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useId, useState } from "react";

import { DateTime } from "../findings/shared";
import { useRollbackFlow } from "../flows/contentApi";
import { Dialog, NoteField } from "../flows/Dialog";
import { ErrorNotice } from "../flows/parts";
import { flowRoutePaths } from "../flows/paths";
import { useLocale, useT } from "../i18n";
import { routePaths } from "../shell/paths";
import styles from "./Admin.module.css";
import {
  byCanaryAttention,
  canaryState,
  mayRollback,
  maySeeCanaries,
  offersRollback,
  type CanaryState,
} from "./canary";
import {
  canaryOverviewQueryOptions,
  latestCanaryRunQueryOptions,
  type CanaryHealth,
  type CanaryStep,
} from "./canaryApi";

const REASON_MAX = 2000;

const STATE_BADGE: Readonly<Record<CanaryState, string | undefined>> = {
  degraded: styles.badgeDanger,
  failing: styles.badgeDanger,
  unknown: styles.badgeNeutral,
  passing: styles.badgeSuccess,
};

const STEP_BADGE: Readonly<Record<CanaryStep["status"], string | undefined>> = {
  pending: styles.badgeNeutral,
  passed: styles.badgeSuccess,
  failed: styles.badgeDanger,
  skipped: styles.badgeNeutral,
};

function useDuration(): (ms: number) => string {
  const t = useT();
  const locale = useLocale();
  const format = new Intl.NumberFormat(locale, { maximumFractionDigits: 1 });
  return (ms) =>
    ms < 1000
      ? t("admin.canary.ms", { ms: format.format(ms) })
      : ms < 120_000
        ? t("admin.canary.seconds", { seconds: format.format(ms / 1000) })
        : t("admin.canary.minutes", { minutes: format.format(ms / 60_000) });
}

/** The newest run of one subject, step by step: name, status, duration, message. */
function LastRun({ item, compact = false }: { item: CanaryHealth; compact?: boolean }) {
  const t = useT();
  const runs = useQuery(latestCanaryRunQueryOptions(item));
  const run = runs.data?.items[0];
  if (runs.isError) return <p className={styles.muted}>{t("admin.canary.runFailed")}</p>;
  if (run === undefined) return null;
  return (
    <div className={styles.canaryRun}>
      <p className={styles.muted}>
        {t("admin.canary.lastRun", { trigger: t(`admin.canary.trigger.${run.trigger}`) })}{" "}
        <DateTime iso={run.startedAt} />
        {run.version == null ? null : ` ${t("admin.canary.ofVersion", { version: run.version })}`}
      </p>
      {compact ? (
        <details
          className={styles.stepsDisclosure}
          aria-label={t("admin.canary.stepsLabel", { name: item.name })}
        >
          <summary>{t("admin.canary.showSteps", { count: run.steps.length })}</summary>
          <Steps item={item} steps={run.steps} />
        </details>
      ) : (
        <Steps item={item} steps={run.steps} />
      )}
      {run.errorSummary == null ? null : (
        <p className={styles.muted}>
          {t("admin.canary.couldNotRun")} <code className={styles.mono}>{run.errorSummary}</code>
        </p>
      )}
    </div>
  );
}

/** The steps of one run: name, status, duration, message. */
function Steps({ item, steps }: { item: CanaryHealth; steps: readonly CanaryStep[] }) {
  const t = useT();
  const duration = useDuration();
  return (
    <ol className={styles.steps} aria-label={t("admin.canary.stepsLabel", { name: item.name })}>
      {steps.map((step) => (
        <li key={step.name} className={styles.step} data-status={step.status}>
          <span>{t(`admin.canary.step.${step.name}`)}</span>{" "}
          <span className={STEP_BADGE[step.status]}>
            {t(`admin.canary.stepStatus.${step.status}`)}
          </span>
          {step.durationMs == null ? null : (
            <span className={styles.muted}> {duration(step.durationMs)}</span>
          )}
          {step.message == null ? null : <span className={styles.stepMessage}>{step.message}</span>}
        </li>
      ))}
    </ol>
  );
}

function StateLine({ item }: { item: CanaryHealth }) {
  const t = useT();
  const state = canaryState(item);
  const step =
    item.lastFailedStep == null
      ? t("admin.canary.unknownStep")
      : t(`admin.canary.step.${item.lastFailedStep}`);
  if (state === "passing") {
    return (
      <p className={styles.success}>
        {t("admin.canary.passingSince")} <DateTime iso={item.lastRunAt} />
      </p>
    );
  }
  if (state === "unknown") return <p className={styles.muted}>{t("admin.canary.unknown")}</p>;
  return (
    <p className={styles.error}>
      {t(state === "degraded" ? "admin.canary.degradedAt" : "admin.canary.failingAt", {
        step,
        count: item.consecutiveFailures ?? 0,
      })}{" "}
      <DateTime iso={item.lastFailureAt ?? item.lastRunAt} />
    </p>
  );
}

function RollbackDialog({
  item,
  onClose,
}: {
  item: CanaryHealth;
  onClose: (done: boolean) => void;
}) {
  const t = useT();
  const rollback = useRollbackFlow();
  const [reason, setReason] = useState("");
  const from = item.version ?? 0;
  const to = item.rollbackVersion ?? 0;
  return (
    <Dialog
      title={t("admin.rollback.title", { name: item.name, version: to })}
      description={
        <>
          <dl className={styles.facts}>
            <dt>{t("admin.rollback.now")}</dt>
            <dd>{t("admin.rollback.nowValue", { version: from })}</dd>
            <dt>{t("admin.rollback.failedStep")}</dt>
            <dd>
              {item.lastFailedStep == null
                ? t("admin.canary.unknownStep")
                : t(`admin.canary.step.${item.lastFailedStep}`)}{" "}
              <DateTime iso={item.lastFailureAt} />
            </dd>
            <dt>{t("admin.rollback.target")}</dt>
            <dd>{t("admin.rollback.targetValue", { version: to })}</dd>
          </dl>
          <p>{t("admin.rollback.body", { from, to })}</p>
        </>
      }
      submitLabel={t("admin.rollback.action", { version: to })}
      danger
      pending={rollback.isPending}
      canSubmit={reason.trim() !== ""}
      onClose={() => onClose(false)}
      onSubmit={() =>
        rollback.mutate(
          {
            flowId: item.flowId ?? "",
            body: { fromVersion: from, toVersion: to, reason: reason.trim() },
          },
          { onSuccess: () => onClose(true) },
        )
      }
    >
      <NoteField
        label={t("admin.rollback.reason")}
        hint={t("admin.rollback.audited")}
        value={reason}
        required
        maxLength={REASON_MAX}
        onChange={setReason}
      />
      {rollback.isError ? <ErrorNotice error={rollback.error} /> : null}
    </Dialog>
  );
}

function CanaryItem({
  item,
  roles,
  headingLevel,
  compact,
  onRolledBack,
}: {
  item: CanaryHealth;
  roles: readonly string[] | undefined;
  headingLevel: 2 | 3 | 4;
  compact: boolean;
  onRolledBack: (item: CanaryHealth) => void;
}) {
  const t = useT();
  const headingId = useId();
  const [open, setOpen] = useState(false);
  const Heading = (["h2", "h3", "h4"] as const)[headingLevel - 2] ?? "h3";
  const state = canaryState(item);
  const canRollback = offersRollback(item) && mayRollback(roles);
  return (
    <li
      className={compact ? `${styles.canary} ${styles.canaryCompact}` : styles.canary}
      data-state={state}
      aria-labelledby={headingId}
    >
      <div className={styles.cardHeader}>
        <Heading id={headingId} className={styles.h3}>
          {item.subject === "flow" && item.flowId != null ? (
            <Link to={flowRoutePaths.flow} params={{ flowId: item.flowId }}>
              {item.name}
            </Link>
          ) : (
            <Link to={routePaths.adminAutomations}>{item.name}</Link>
          )}
        </Heading>
        <span className={styles.badges}>
          <span className={styles.badgeNeutral}>{t(`admin.canary.subject.${item.subject}`)}</span>
          {item.version == null ? null : (
            <span className={styles.badgeNeutral}>
              {t("admin.canary.prodVersion", { version: item.version })}
            </span>
          )}
          <span className={STATE_BADGE[state]}>{t(`admin.canary.state.${state}`)}</span>
        </span>
      </div>
      <StateLine item={item} />
      <LastRun item={item} compact={compact} />
      {offersRollback(item) ? (
        canRollback ? (
          <div className={styles.actions}>
            <button type="button" className={styles.primary} onClick={() => setOpen(true)}>
              {t("admin.rollback.action", { version: item.rollbackVersion ?? 0 })}
            </button>
          </div>
        ) : (
          <p className={styles.muted}>
            {t("admin.rollback.adminOnly", { version: item.rollbackVersion ?? 0 })}
          </p>
        )
      ) : null}
      {open ? (
        <RollbackDialog
          item={item}
          onClose={(done) => {
            setOpen(false);
            if (done) onRolledBack(item);
          }}
        />
      ) : null}
    </li>
  );
}

export interface CanaryListProps {
  roles: readonly string[] | undefined;
  /** Only flows or only automation rules; both when left out. */
  subject?: "flow" | "automation";
  /** Level of each item's heading. */
  headingLevel?: 2 | 3 | 4;
  /** Only the items that are not passing (the admin home). */
  attentionOnly?: boolean;
  /** One short row per canary, the steps behind a disclosure (Platform › Capabilities). */
  compact?: boolean;
}

/**
 * The canary health items, degraded and failing first; loads the overview itself.
 *
 * Canary health in PROD (LIVE L7, L10): per flow and automation rule, whether the
 * synthetic end-to-end check passes, the last run with its steps, the last failure, and
 * for a degraded flow "Roll back to vN". Shown on the admin home and the flows overview.
 * Rolling back is one click by any platform admin (it returns to what was approved
 * before), needs a reason and is audited. Steps carry names, counts and durations only.
 */
export function CanaryList({
  roles,
  subject,
  headingLevel = 3,
  attentionOnly = false,
  compact = false,
}: CanaryListProps) {
  const t = useT();
  const allowed = maySeeCanaries(roles);
  const overview = useQuery({ ...canaryOverviewQueryOptions, enabled: allowed });
  const [done, setDone] = useState("");
  if (!allowed) return null;
  if (overview.isPending) {
    return (
      <p role="status" className={styles.muted}>
        {t("admin.loading")}
      </p>
    );
  }
  if (overview.isError) return <ErrorNotice error={overview.error} />;
  const all = (overview.data.items ?? [])
    .filter((item) => subject === undefined || item.subject === subject)
    .sort(byCanaryAttention);
  const items = attentionOnly ? all.filter((item) => canaryState(item) !== "passing") : all;
  const passing = all.length - all.filter((item) => canaryState(item) !== "passing").length;
  return (
    <>
      <p className={styles.muted}>
        {t("admin.canary.summary", {
          passing,
          total: all.length,
          minutes: overview.data.intervalMinutes ?? 15,
        })}
      </p>
      <p role="status" className={done === "" ? styles.muted : styles.success}>
        {done}
      </p>
      {all.length === 0 ? <p className={styles.muted}>{t("admin.canary.none")}</p> : null}
      {items.length > 0 ? (
        <ul className={compact ? `${styles.canaries} ${styles.canariesCompact}` : styles.canaries}>
          {items.map((item) => (
            <CanaryItem
              key={`${item.subject}:${item.flowId ?? item.automationId ?? ""}`}
              item={item}
              roles={roles}
              headingLevel={headingLevel}
              compact={compact}
              onRolledBack={(rolled) =>
                setDone(
                  t("admin.rollback.done", {
                    name: rolled.name,
                    version: rolled.rollbackVersion ?? 0,
                  }),
                )
              }
            />
          ))}
        </ul>
      ) : null}
    </>
  );
}

/** A section with its own heading: the canaries on the flows overview. */
export function CanaryPanel({
  roles,
  subject,
}: {
  roles: readonly string[] | undefined;
  subject?: "flow" | "automation";
}) {
  const t = useT();
  const headingId = useId();
  if (!maySeeCanaries(roles)) return null;
  return (
    <section className={styles.canaryPanel} aria-labelledby={headingId}>
      <h2 id={headingId} className={styles.h2}>
        {t("admin.canary.title")}
      </h2>
      <p className={styles.muted}>{t("admin.canary.intro")}</p>
      <CanaryList roles={roles} {...(subject === undefined ? {} : { subject })} />
    </section>
  );
}

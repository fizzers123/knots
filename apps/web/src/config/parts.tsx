import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import type { ConfigDomainId } from "@vibesoar/contracts-ts";
import { useId, type ReactNode } from "react";

import { stepUpHref } from "../access/api";
import { DateTime } from "../findings/shared";
import type { SessionUser } from "../findings/sharedApi";
import { useT, type Translate } from "../i18n";
import { meQueryOptions } from "../ticket/queries";
import { buttonClassName, Chip, PageHeader, type ChipTone, type Crumb } from "../ui";
import { configAccess, configPlace, mayReadEvidence, type ConfigAccess } from "./access";
import {
  ConfigStepUpError,
  configErrorKey,
  currentActivationQueryOptions,
  type ConfigActivation,
  type ConfigVersion,
  type GateCheck,
  type PromotionGate,
} from "./api";
import styles from "./Config.module.css";
import { justificationLength, justificationProblem, JUSTIFICATION_MAX } from "./justification";
import type { Direction } from "./matrix";
import { configRoutePaths } from "./paths";

/**
 * Presentation pieces shared by the access configuration views. Everything from the API
 * is rendered as text, never as HTML: the justification, notes, documents and diffs too.
 *
 * The breadcrumb of a page of Access configuration: where the person's sidebar lists it
 * (`configPlace`), then "Access configuration", then `trail`. The last item is the current
 * page. Built from `GET /me`, which the page's gate reads anyway (no extra request).
 */
export function useConfigCrumbs(trail: readonly Crumb[]): Crumb[] {
  const t = useT();
  const me = useQuery(meQueryOptions);
  const place = me.data === undefined ? undefined : configPlace(me.data.user.roles);
  const root: Crumb[] =
    place === "platform"
      ? [{ label: t("shell.nav.platform") }]
      : place === "ownerReview"
        ? [{ label: t("shell.nav.compliance") }, { label: t("shell.nav.ownerReview") }]
        : [];
  const home: Crumb =
    trail.length === 0
      ? { label: t("config.page.title") }
      : { label: t("config.page.title"), href: configRoutePaths.domains };
  return [...root, home, ...trail];
}

export interface ConfigPageHeaderProps {
  /** The items after "Access configuration"; empty on the domains page itself. */
  trail: readonly Crumb[];
  title: ReactNode;
  chips?: ReactNode;
  actions?: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
}

/** The kit's page header (ADR 0020 U3) with the breadcrumb of `useConfigCrumbs`. */
export function ConfigPageHeader({ trail, ...rest }: ConfigPageHeaderProps) {
  const breadcrumbs = useConfigCrumbs(trail);
  return <PageHeader breadcrumbs={breadcrumbs} {...rest} />;
}

export function Loading() {
  const t = useT();
  return (
    <p className={styles.muted} role="status">
      {t("config.loading")}
    </p>
  );
}

/** A failed request: the explanation from its contract code and reason, and step-up. */
export function ErrorNotice({ error }: { error: unknown }) {
  const t = useT();
  const returnTo = `${window.location.pathname}${window.location.search}`;
  return (
    <div className={styles.alert} role="alert">
      <p>{t(configErrorKey(error))}</p>
      {error instanceof ConfigStepUpError ? (
        <a className={buttonClassName()} href={stepUpHref(error.stepUpUrl, returnTo)}>
          {t("config.stepUp.action")}
        </a>
      ) : null}
    </div>
  );
}

export interface ConfigGateProps {
  children: (access: Exclude<ConfigAccess, "none">, user: SessionUser) => ReactNode;
}

/** Renders `children` only for the readers of the pipeline's rules (G17). */
export function ConfigGate({ children }: ConfigGateProps) {
  const t = useT();
  const me = useQuery(meQueryOptions);
  if (me.isPending) return <Loading />;
  if (me.isError) return <ErrorNotice error={me.error} />;
  const access = configAccess(me.data.user.roles);
  if (access === "none") {
    return (
      <p role="alert" className={styles.notice}>
        {t("config.forbidden")}
      </p>
    );
  }
  return <>{children(access, me.data.user)}</>;
}

/** A 403 for an approver outside the owner team gets its own explanation. */
export function ReadFailed({ error, access }: { error: unknown; access: ConfigAccess }) {
  const t = useT();
  if (access === "owner" && error instanceof Error && "status" in error && error.status === 403) {
    return (
      <p role="alert" className={styles.notice}>
        {t("config.forbidden.owner")}
      </p>
    );
  }
  return <ErrorNotice error={error} />;
}

export function ShortSha({ sha }: { sha: string | null | undefined }) {
  const t = useT();
  if (sha == null) return <span>{t("config.baseline")}</span>;
  return (
    <code className={styles.mono} title={sha}>
      {sha.slice(0, 12)}
    </code>
  );
}

export function FullHash({ value }: { value: string | null | undefined }) {
  const t = useT();
  if (value == null) return <span>{t("config.none")}</span>;
  return <code className={`${styles.mono} ${styles.hash}`}>{value}</code>;
}

const STATUS_TONE: Readonly<Record<ConfigVersion["status"], ChipTone>> = {
  draft: "neutral",
  invalid: "danger",
  validated: "info",
  in_test: "warning",
  in_prod: "success",
  degraded: "danger",
  retired: "neutral",
};

/** The status as a named chip: the word carries it, the tone only repeats it. */
export function VersionStatus({ status }: { status: ConfigVersion["status"] }) {
  const t = useT();
  return <Chip tone={STATUS_TONE[status]}>{t(`config.status.${status}`)}</Chip>;
}

export function DirectionBadge({ direction }: { direction: Direction }) {
  const t = useT();
  return (
    <span className={styles.cell} data-direction={direction}>
      <span className={styles.cellWord}>{t(`config.direction.${direction}`)}</span>
    </span>
  );
}

export function VersionLink({ domain, version }: { domain: ConfigDomainId; version: number }) {
  const t = useT();
  return (
    <Link to={configRoutePaths.version} params={{ domain, version: String(version) }}>
      {t("config.version.short", { version })}
    </Link>
  );
}

/** The justification as given: plain text in a block, never markup. */
export function JustificationText({ text }: { text: string | null | undefined }) {
  const t = useT();
  if (text == null || text === "") return <span>{t("config.none")}</span>;
  return <span className={styles.text}>{text}</span>;
}

export interface JustificationFieldProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  /** Show the problem only once the person typed or tried to submit. */
  touched: boolean;
}

/**
 * The mandatory justification (C7, BD-001): 20 to 2000 characters once trimmed, one
 * paragraph without control characters. The counter and the problem are announced.
 */
export function JustificationField({ label, value, onChange, touched }: JustificationFieldProps) {
  const t = useT();
  const id = useId();
  const hintId = `${id}-hint`;
  const countId = `${id}-count`;
  const errorId = `${id}-error`;
  const problem = justificationProblem(value);
  const showProblem = touched && problem !== undefined;
  return (
    <div className={styles.field}>
      <label htmlFor={id} className={styles.label}>
        {label}
      </label>
      <p id={hintId} className={styles.muted}>
        {t("config.justification.hint")}
      </p>
      <textarea
        id={id}
        className={styles.textarea}
        rows={3}
        maxLength={JUSTIFICATION_MAX + 200}
        required
        aria-required="true"
        aria-invalid={showProblem}
        aria-describedby={[hintId, countId, showProblem ? errorId : ""].filter(Boolean).join(" ")}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
      <p id={countId} className={styles.muted} aria-live="polite">
        {t("config.justification.count", { count: justificationLength(value) })}
      </p>
      {showProblem ? (
        <p id={errorId} className={styles.fieldError} role="alert">
          {t(`config.justification.${problem}`)}
        </p>
      ) : null}
    </div>
  );
}

const OUTCOME_MARK = { passed: "✓", waived: "✓", failed: "✗" } as const;

function outcome(check: GateCheck): keyof typeof OUTCOME_MARK {
  if (!check.passed) return "failed";
  return check.waived === true ? "waived" : "passed";
}

function CheckEvidence({ check, gate }: { check: GateCheck; gate: PromotionGate }) {
  const t = useT();
  const parts: ReactNode[] = [];
  if (check.name === "shadow" && check.shadowHours != null) {
    parts.push(
      t("config.gate.evidence.shadow", {
        hours: Math.floor(check.shadowHours),
        decisions: check.shadowDecisions ?? 0,
        minHours: gate.shadowMinHours ?? 24,
        minDecisions: gate.shadowMinDecisions ?? 1000,
      }),
    );
  }
  if (check.impactSha256 != null) {
    parts.push(t("config.gate.evidence.impact", { hash: check.impactSha256.slice(0, 12) }));
  }
  if (check.approvalId != null) parts.push(t("config.gate.evidence.approval"));
  for (const [ids, key] of [
    [check.caseIdsFailed, "config.gate.evidence.casesFailed"],
    [check.caseIdsRemoved, "config.gate.evidence.casesRemoved"],
    [check.caseIdsChanged, "config.gate.evidence.casesChanged"],
  ] as const) {
    if (ids !== undefined && ids.length > 0) parts.push(t(key, { ids: ids.join(", ") }));
  }
  if (parts.length === 0 && check.justification == null) return null;
  return (
    <>
      {parts.map((part, index) => (
        <p key={index} className={styles.muted}>
          {part}
        </p>
      ))}
      {check.justification != null ? (
        <p className={styles.muted}>
          {t("config.gate.evidence.justification")} <JustificationText text={check.justification} />
        </p>
      ) : null}
    </>
  );
}

/** The promotion gate for the caller: every check, its outcome, refusal and evidence. */
export function GateChecklist({
  gate,
  headingLevel = 3,
}: {
  gate: PromotionGate;
  headingLevel?: 2 | 3;
}) {
  const t = useT();
  const headingId = useId();
  const Heading = headingLevel === 2 ? "h2" : "h3";
  return (
    <section aria-labelledby={headingId}>
      <Heading id={headingId} className={headingLevel === 2 ? styles.h2 : styles.h3}>
        {t("config.gate.title")}
      </Heading>
      <p className={gate.allowed ? styles.successText : styles.warningText}>
        {t(gate.allowed ? "config.gate.allowed" : "config.gate.refused")}
      </p>
      <ul className={styles.checklist}>
        {gate.checks.map((check) => {
          const result = outcome(check);
          return (
            <li key={check.name} className={styles.check} data-outcome={result}>
              <span className={styles.checkMark} aria-hidden="true">
                {OUTCOME_MARK[result]}
              </span>
              <div className={styles.checkBody}>
                <p className={styles.checkTitle}>{t(`config.gate.check.${check.name}`)}</p>
                <p className={styles.checkOutcome}>{t(`config.gate.outcome.${result}`)}</p>
                {check.refusal != null ? (
                  <p className={styles.failureText}>{t(`config.refusal.${check.refusal}`)}</p>
                ) : null}
                <CheckEvidence check={check} gate={gate} />
              </div>
            </li>
          );
        })}
      </ul>
      <p className={styles.muted}>
        {t("config.gate.evaluated")} <DateTime iso={gate.evaluatedAt} />
      </p>
    </section>
  );
}

/**
 * The break-glass banner (ADR 0017 section 5) for platform admins and auditors: the
 * activation in force now was made by `vs-config activate`, outside the life cycle. It
 * stays until the next promotion or rollback (`activation.break_glass_pending`); there is
 * no acknowledge route in the contract yet.
 */
export function BreakGlassBanner({
  domain,
  roles,
}: {
  domain: ConfigDomainId;
  roles: readonly string[];
}) {
  const t = useT();
  const allowed = mayReadEvidence(roles);
  const inForce = useQuery({ ...currentActivationQueryOptions(domain), enabled: allowed });
  const activation = inForce.data?.activation ?? undefined;
  if (!allowed || activation === undefined || activation.kind !== "break_glass") return null;
  return (
    <div className={styles.banner} role="alert">
      <p className={styles.checkTitle}>{t("config.breakGlass.title", { domain })}</p>
      <p>
        {t("config.breakGlass.body", {
          version: activation.version,
          from: activation.fromVersion ?? 0,
          by: activation.activatedBy,
        })}{" "}
        <DateTime iso={activation.activatedAt} />
      </p>
      <p>{t("config.breakGlass.until")}</p>
    </div>
  );
}

/** "Promotion: v1 → v2 by admin2"; the first activation has no previous version. */
export function activationText(activation: ConfigActivation, t: Translate): string {
  const params = {
    kind: t(`config.activation.kind.${activation.kind}`),
    version: activation.version,
    by: activation.activatedBy,
  };
  return activation.fromVersion == null
    ? t("config.activation.lineFirst", params)
    : t("config.activation.line", { ...params, from: activation.fromVersion });
}

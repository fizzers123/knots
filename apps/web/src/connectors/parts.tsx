import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import type { ReactNode } from "react";

import { stepUpHref } from "../access/api";
import { DateTime } from "../findings/shared";
import type { SessionUser } from "../findings/sharedApi";
import flowStyles from "../flows/Flows.module.css";
import { useT } from "../i18n";
import { meQueryOptions } from "../ticket/queries";
import {
  ConnectorStepUpError,
  connectorErrorKey,
  type ConnectorDefinition,
  type ConnectorVersion,
} from "./api";
import css from "./Connectors.module.css";
import { connectorRoutePaths } from "./paths";
import { connectorAccess, type Blocker, type ConnectorAccess } from "./permissions";

export const styles = flowStyles;
export { css };

/**
 * The loading state of the connector views. Every presentation piece of this module
 * renders API text as text, never as HTML: documents, scripts, diffs and justifications
 * included.
 */
export function Loading() {
  const t = useT();
  return (
    <p className={styles.muted} role="status">
      {t("connectors.loading")}
    </p>
  );
}

/** A failed request: the explanation from its contract code or reason, and the step-up link. */
export function ErrorNotice({ error }: { error: unknown }) {
  const t = useT();
  const returnTo = `${window.location.pathname}${window.location.search}`;
  return (
    <div className={styles.alert} role="alert">
      <p>{t(connectorErrorKey(error))}</p>
      {error instanceof ConnectorStepUpError ? (
        <a className={styles.button} href={stepUpHref(error.stepUpUrl, returnTo)}>
          {t("connectors.stepUp.action")}
        </a>
      ) : null}
    </div>
  );
}

export interface ConnectorGateProps {
  /** Lets an `approver` through as well: the owner review of one version (CN-020). */
  ownerReview?: boolean;
  children: (access: ConnectorAccess, user: SessionUser) => ReactNode;
}

/** Renders `children` only for `connector.read` roles (and the owner review when asked). */
export function ConnectorGate({ ownerReview = false, children }: ConnectorGateProps) {
  const t = useT();
  const me = useQuery(meQueryOptions);
  if (me.isPending) return <Loading />;
  if (me.isError) return <ErrorNotice error={me.error} />;
  const access = connectorAccess(me.data.user.roles);
  if (!access.read && !(ownerReview && access.approveOwner)) {
    return (
      <p role="alert" className={styles.notice}>
        {t("connectors.forbidden")}
      </p>
    );
  }
  return <>{children(access, me.data.user)}</>;
}

/** The first 12 characters of a commit or hash; the full value is in the tooltip. */
export function ShortSha({ sha }: { sha: string }) {
  return (
    <code className={styles.mono} title={sha}>
      {sha.slice(0, 12)}
    </code>
  );
}

export function FullHash({ value }: { value: string }) {
  return <code className={`${styles.mono} ${styles.hash}`}>{value}</code>;
}

const STATUS_CLASS: Readonly<Record<ConnectorVersion["status"], string | undefined>> = {
  draft: styles.badgeNeutral,
  invalid: styles.badgeDanger,
  validated: styles.badgeInfo,
  in_test: styles.badgeWarning,
  in_prod: styles.badgeSuccess,
  degraded: styles.badgeDanger,
  retired: styles.badgeNeutral,
};

export function VersionStatus({ status }: { status: ConnectorVersion["status"] }) {
  const t = useT();
  return (
    <span className={`${styles.badge} ${STATUS_CLASS[status] ?? ""}`}>
      {t(`connectors.status.${status}`)}
    </span>
  );
}

export function VersionLink({ connectorId, version }: { connectorId: string; version: number }) {
  const t = useT();
  return (
    <Link to={connectorRoutePaths.version} params={{ connectorId, version: String(version) }}>
      {t("connectors.version.short", { version })}
    </Link>
  );
}

/** The emergency stop banner (K18): shown wherever the connector is. */
export function StopBanner({ definition }: { definition: ConnectorDefinition }) {
  const t = useT();
  const stopped = definition.stopped;
  if (stopped == null) return null;
  return (
    <div className={css.banner} role="status" data-banner="stopped">
      <p className={css.bannerTitle}>
        {t("connectors.stop.banner", { id: definition.connectorId })}
      </p>
      <p>
        {t("connectors.stop.bannerBy", { user: stopped.stoppedBy })}{" "}
        <DateTime iso={stopped.stoppedAt} />
      </p>
    </div>
  );
}

/** Why an action is not possible; the button points here with `aria-describedby`. */
export function BlockerList({ id, blockers }: { id: string; blockers: readonly Blocker[] }) {
  const t = useT();
  if (blockers.length === 0) return null;
  return (
    <ul id={id} className={styles.blockers}>
      {blockers.map((blocker) => (
        <li key={blocker.key}>{t(blocker.key, blocker.params)}</li>
      ))}
    </ul>
  );
}

/** A justification or reason: plain text in a paragraph, never HTML (BD-001). */
export function PlainText({ value }: { value: string | null | undefined }) {
  const t = useT();
  if (value == null || value === "") return <span>{t("connectors.none")}</span>;
  return <span className={styles.text}>{value}</span>;
}

export function Chips({ values, label }: { values: readonly string[]; label: string }) {
  const t = useT();
  if (values.length === 0) return <span className={styles.muted}>{t("connectors.none")}</span>;
  return (
    <ul className={css.chips} aria-label={label}>
      {values.map((value) => (
        <li key={value} className={css.chip}>
          {value}
        </li>
      ))}
    </ul>
  );
}

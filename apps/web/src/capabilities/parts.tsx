import { useQuery } from "@tanstack/react-query";
import {
  ConnectorGateRefusal,
  NotebookGateRefusal,
  NotebookRefusal,
  PromotionRefusal,
} from "@vibesoar/contracts-ts";
import type { ReactNode } from "react";

import { stepUpHref } from "../access/api";
import type { SessionUser } from "../findings/sharedApi";
import { useT } from "../i18n";
import { meQueryOptions } from "../ticket/queries";
import { Chip, InAppLink } from "../ui";
import { ApiError } from "../shell/api";
import { InvalidNotebookRequestError, NotebookStepUpError, type NotebookRef } from "./api";
import styles from "./Capabilities.module.css";
import { fileName, notebookAddress, notebookHref } from "./paths";

/**
 * Pieces shared by the capability pages: who may do what (the UI hides only what the API
 * would refuse anyway), loading and error states with translated refusals, and the
 * notebook link with its version chips. All API text is rendered as text.
 *
 * What the caller's roles allow on these pages (`vibesoar_policy.notebooks`, NB-002).
 */
export interface CapabilityAccess {
  /** `capability.read` and `notebook.read`: platform admins, SOC leads, internal audit. */
  read: boolean;
  /** Sync, deploy, promote, roll back: platform admins. */
  manage: boolean;
  /** Mark a PROD version degraded: platform admins and SOC leads. */
  degrade: boolean;
  /** Stop and resume a source (K18): platform admins and SOC leads. */
  stop: boolean;
  /** The evidence bundle: internal audit and platform admins. */
  evidence: boolean;
  /** The Connection window: platform admins only. */
  connection: boolean;
  /** Owner approval (ADR 0018 K5): approvers of the owner team; the API checks the team. */
  approveOwner: boolean;
}

export function capabilityAccess(roles: readonly string[] | undefined): CapabilityAccess {
  const has = (role: string) => (roles ?? []).includes(role);
  const admin = has("platform_admin");
  const lead = has("soc_lead");
  return {
    read: admin || lead || has("auditor"),
    manage: admin,
    degrade: admin || lead,
    stop: admin || lead,
    evidence: admin || has("auditor"),
    connection: admin,
    approveOwner: has("approver"),
  };
}

export function Loading() {
  const t = useT();
  return (
    <p className={styles.muted} role="status">
      {t("capabilities.loading")}
    </p>
  );
}

/** The lint waiver's reasons (AN-071, `vibesoar_contracts.lint.LintRefusal`). */
const LINT_WAIVER_REFUSALS = [
  "lint_unavailable",
  "lint_config_unavailable",
  "lint_finding_missing",
  "lint_not_blocking",
  "lint_not_waivable",
  "lint_expiry_invalid",
  "waiver_expired",
] as const;

/** The life cycle routes' own reasons (NB-015). */
const LIFE_CYCLE_REFUSALS = [
  "already_approved",
  "already_degraded",
  "no_prod_version",
  "not_deployable",
  "repository_unavailable",
  "scenario_invalid",
  "stale_commit",
  "sync_running",
] as const;

/** The draft workspaces' reasons (NB-074, the edit page). */
const DRAFT_REFUSALS = [
  "stale_draft",
  "draft_unchanged",
  "draft_empty",
  "draft_invalid",
  "draft_diverged",
  "draft_conflict",
  "draft_refused",
  "draft_submitted",
  "draft_exists",
  "draft_branch_invalid",
  "content_moved",
  "notebook_unchanged",
  "drafts_unavailable",
  "content_repository_refused",
  "drafts_folder_refused",
] as const;

/** Every refusal code the notebook, gate, flow and connector routes answer with. */
export const REFUSAL_CODES: readonly string[] = [
  ...new Set([
    ...Object.values(NotebookGateRefusal),
    ...Object.values(NotebookRefusal),
    ...Object.values(PromotionRefusal),
    ...Object.values(ConnectorGateRefusal),
    ...LINT_WAIVER_REFUSALS,
    ...LIFE_CYCLE_REFUSALS,
    ...DRAFT_REFUSALS,
  ]),
];

const KNOWN = new Set(REFUSAL_CODES);

/** Catalog key of a refusal code; `undefined` for a code the catalog does not know. */
export function refusalKey(code: string | null | undefined): string | undefined {
  return code != null && KNOWN.has(code) ? `capabilities.refusal.${code}` : undefined;
}

/** Catalog key explaining a failed request, from its code and `details.reason` only. */
export function errorKey(error: unknown): string {
  if (error instanceof InvalidNotebookRequestError) return "capabilities.error.invalid";
  if (!(error instanceof ApiError)) return "capabilities.error.failed";
  const known = refusalKey(error.reason) ?? refusalKey(error.code);
  if (known !== undefined) return known;
  if (error.code === "step_up_required" || error.code === "mfa_required") {
    return "capabilities.error.stepUp";
  }
  if (error.kind === "invalid_response") return "capabilities.error.invalidResponse";
  if (error.status === 403) return "capabilities.error.forbidden";
  if (error.status === 404) return "capabilities.error.notFound";
  if (error.status === 409) return "capabilities.error.conflict";
  if (error.status === 422) return "capabilities.error.invalid";
  if (error.status === 429) return "capabilities.error.rateLimited";
  if (error.status === 503) return "capabilities.error.unavailable";
  return "capabilities.error.failed";
}

/** A failed request: the translated explanation, and the step-up link when MFA is due. */
export function ErrorNotice({ error }: { error: unknown }) {
  const t = useT();
  const returnTo = `${window.location.pathname}${window.location.search}`;
  return (
    <div className={styles.alert} role="alert">
      <p>{t(errorKey(error))}</p>
      {error instanceof NotebookStepUpError ? (
        <a className={styles.link} href={stepUpHref(error.stepUpUrl, returnTo)}>
          {t("capabilities.stepUp.action")}
        </a>
      ) : null}
    </div>
  );
}

export interface AccessGateProps {
  children: (access: CapabilityAccess, user: SessionUser) => ReactNode;
  /** Let a role without `read` through (an approver reviewing one version). */
  allow?: (access: CapabilityAccess) => boolean;
}

/** Renders `children` for the readers of these pages; everyone else gets the reason. */
export function AccessGate({ children, allow }: AccessGateProps) {
  const t = useT();
  const me = useQuery(meQueryOptions);
  if (me.isPending) return <Loading />;
  if (me.isError) return <ErrorNotice error={me.error} />;
  const access = capabilityAccess(me.data.user.roles);
  if (!access.read && !(allow?.(access) ?? false)) {
    return (
      <p role="alert" className={styles.notice}>
        {t("capabilities.forbidden")}
      </p>
    );
  }
  return <>{children(access, me.data.user)}</>;
}

/** "PROD v3", "TEST v4" (dashed): where a notebook's versions are. */
export function VersionChips({
  prod,
  test,
}: {
  prod: number | null | undefined;
  test: number | null | undefined;
}) {
  const t = useT();
  return (
    <>
      {prod == null ? null : (
        <Chip shape="box" mono>
          {t("capabilities.version.prod", { version: prod })}
        </Chip>
      )}
      {test == null ? null : (
        <Chip shape="box" mono dashed>
          {t("capabilities.version.test", { version: test })}
        </Chip>
      )}
    </>
  );
}

/** A notebook's file name as a link to its page (the id checked first), else as text. */
export function NotebookLink({
  id,
  search,
  children,
}: {
  id: string;
  search?: Readonly<Record<string, unknown>>;
  children?: ReactNode;
}) {
  const address = notebookAddress(id);
  const label = children ?? (address === undefined ? id : fileName(address.stem));
  if (address === undefined) return <span className={styles.mono}>{label}</span>;
  return (
    <InAppLink href={notebookHref(address, search)} className={styles.notebookLink}>
      {label}
    </InAppLink>
  );
}

/** A notebook as a card line: link, PROD and TEST chips, stopped. */
export function NotebookLine({
  notebook,
  search,
  extra,
}: {
  notebook: NotebookRef;
  search?: Readonly<Record<string, unknown>>;
  extra?: ReactNode;
}) {
  const t = useT();
  return (
    <span className={styles.notebookLine}>
      <NotebookLink id={notebook.id} {...(search === undefined ? {} : { search })} />
      {extra}
      <VersionChips prod={notebook.prodVersion} test={notebook.testVersion} />
      {notebook.stopped === true ? <Chip tone="danger">{t("capabilities.stopped")}</Chip> : null}
    </span>
  );
}

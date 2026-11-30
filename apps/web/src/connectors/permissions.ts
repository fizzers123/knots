import type { Blocker } from "../flows/permissions";

export type { Blocker };

/** What the caller may do; every flag is false for a role without `connector.read`. */
export interface ConnectorAccess {
  /** `connector.read`: `platform_admin`, `soc_lead`, `auditor`. */
  read: boolean;
  /** `connector.sync`, `.deploy`, `.test_run`, `.promote`, `.rollback`: `platform_admin`. */
  manage: boolean;
  /** `connector.mark_degraded`: `platform_admin`, `soc_lead`. */
  markDegraded: boolean;
  /** `connector.emergency_stop` (stop and resume): `platform_admin`, `soc_lead`. */
  stop: boolean;
  /** `connector.evidence_read` (evidence and as-of): `auditor`, `platform_admin`. */
  evidence: boolean;
  /**
   * `connector.approve_owner`: an `approver`. The API also requires the owner team
   * (`VIBESOAR_CONFIG_OWNER_GROUP`) and lets such an approver read exactly the version under
   * approval; everything else answers 403 or 404 for them.
   */
  approveOwner: boolean;
  /** The instance host is shown to platform admins only. */
  seesHost: boolean;
}

const NONE: ConnectorAccess = {
  read: false,
  manage: false,
  markDegraded: false,
  stop: false,
  evidence: false,
  approveOwner: false,
  seesHost: false,
};

/**
 * Who sees and does what in Admin → Connectors, mirrored from vibesoar_policy (the
 * `connector.*` rows of the RBAC baseline, ADR 0018 sections 7 and 8, K17, K18). The UI
 * only hides and explains what the API refuses anyway; the API decides every request
 * (deny by default NFR-04, four-eyes NFR-05).
 */
export function connectorAccess(roles: readonly string[] | undefined): ConnectorAccess {
  if (roles === undefined) return NONE;
  const has = (role: string) => roles.includes(role);
  const admin = has("platform_admin");
  const lead = has("soc_lead");
  const auditor = has("auditor");
  return {
    read: admin || lead || auditor,
    manage: admin,
    markDegraded: admin || lead,
    stop: admin || lead,
    evidence: admin || auditor,
    approveOwner: has("approver"),
    seesHost: admin,
  };
}

/** The menu entry (and the flow page's input line): any `connector.read` role. */
export function readsConnectors(roles: readonly string[]): boolean {
  return connectorAccess(roles).read;
}

/**
 * "Open connector" in the topology panel: the same roles as "Open flow" (platform admins
 * and SOC leads, GP-013), and only for an id that passes the id pattern.
 */
export function opensConnectorFromTopology(roles: readonly string[]): boolean {
  return roles.includes("platform_admin") || roles.includes("soc_lead");
}

/** The fields of a `ConnectorVersion` the four-eyes rule of `connector_promotion_allowed` reads. */
export interface PromoteFacts {
  status: string;
  authorId: string;
  contributorIds?: readonly string[] | undefined;
  deployedBy?: string | null | undefined;
}

/**
 * Mirrors the gate's `four_eyes` check and the status: never the author, a contributor
 * since PROD or the deployer, and only a version in TEST. The server's gate is shown as
 * well and decides; these only explain a disabled button.
 */
export function promoteBlockers(version: PromoteFacts, userId: string | undefined): Blocker[] {
  const blockers: Blocker[] = [];
  if (userId !== undefined) {
    if (version.authorId === userId) blockers.push({ key: "connectors.blocker.ownCommit" });
    else if ((version.contributorIds ?? []).includes(userId)) {
      blockers.push({ key: "connectors.blocker.ownContribution" });
    } else if (version.deployedBy === userId) {
      blockers.push({ key: "connectors.blocker.ownDeployment" });
    }
  }
  if (version.status !== "in_test") blockers.push({ key: "connectors.blocker.notInTest" });
  return blockers;
}

/** Mirrors `owner_approval_allowed`'s conflict rule for the button's explanation. */
export function ownerApprovalBlockers(
  version: PromoteFacts & { ownerApprovalRequired?: boolean | null | undefined },
  userId: string | undefined,
): Blocker[] {
  const blockers: Blocker[] = [];
  if (version.status !== "in_test") blockers.push({ key: "connectors.blocker.notInTest" });
  if (version.ownerApprovalRequired !== true) {
    blockers.push({ key: "connectors.blocker.ownerNotRequired" });
  }
  if (
    userId !== undefined &&
    (version.authorId === userId ||
      (version.contributorIds ?? []).includes(userId) ||
      version.deployedBy === userId)
  ) {
    blockers.push({ key: "connectors.blocker.ownerConflict" });
  }
  return blockers;
}

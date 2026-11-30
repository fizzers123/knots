import type {
  ConfigDomain,
  ConfigVersion,
  GateCheck,
  PromotionGate,
  ShadowEvaluation,
} from "./api";

/**
 * Pure helpers of the life-cycle views (unit-tested): the shadow evaluations a promoter
 * reviews, their totals and bar layout, the gate's refusals, and which steps a version
 * offers. The API's gate decides; these only explain and prefill.
 */
export interface ShadowTotals {
  same: number;
  newlyAllowed: number;
  newlyDenied: number;
  decisions: number;
}

export function countsOf(counts: {
  same?: number | undefined;
  newlyAllowed?: number | undefined;
  newlyDenied?: number | undefined;
}): ShadowTotals {
  const same = counts.same ?? 0;
  const newlyAllowed = counts.newlyAllowed ?? 0;
  const newlyDenied = counts.newlyDenied ?? 0;
  return { same, newlyAllowed, newlyDenied, decisions: same + newlyAllowed + newlyDenied };
}

export function shadowTotals(evaluations: readonly ShadowEvaluation[]): ShadowTotals {
  return evaluations.reduce<ShadowTotals>(
    (total, evaluation) => {
      const counts = countsOf(evaluation.counts);
      return {
        same: total.same + counts.same,
        newlyAllowed: total.newlyAllowed + counts.newlyAllowed,
        newlyDenied: total.newlyDenied + counts.newlyDenied,
        decisions: total.decisions + counts.decisions,
      };
    },
    { same: 0, newlyAllowed: 0, newlyDenied: 0, decisions: 0 },
  );
}

/**
 * The evaluations a promoter reviews and confirms: completed, against the version PROD
 * runs now (the gate counts only those, and only the ones the promoter names).
 */
export function reviewableShadow(
  evaluations: readonly ShadowEvaluation[],
  prodVersion: number | undefined,
): ShadowEvaluation[] {
  return evaluations.filter(
    (evaluation) =>
      evaluation.status === "completed" &&
      prodVersion !== undefined &&
      evaluation.prodVersion === prodVersion,
  );
}

export interface BarSegment {
  kind: "same" | "newlyAllowed" | "newlyDenied";
  /** x and width on a 0–100 axis; widths of non-zero counts are at least 0.5. */
  x: number;
  width: number;
  count: number;
}

/** One stacked bar per evaluation, scaled to its own decisions (a share, not a volume). */
export function barSegments(totals: ShadowTotals): BarSegment[] {
  if (totals.decisions === 0) return [];
  const kinds = ["same", "newlyAllowed", "newlyDenied"] as const;
  const raw = kinds.map((kind) => ({
    kind,
    count: totals[kind],
    width: totals[kind] === 0 ? 0 : Math.max(0.5, (totals[kind] / totals.decisions) * 100),
  }));
  const sum = raw.reduce((total, part) => total + part.width, 0);
  let x = 0;
  const segments: BarSegment[] = [];
  for (const part of raw) {
    if (part.count === 0) continue;
    const width = (part.width / sum) * 100;
    segments.push({ kind: part.kind, x, width, count: part.count });
    x += width;
  }
  return segments;
}

/** The failed checks of a gate, in the gate's order. */
export function failedChecks(gate: PromotionGate): GateCheck[] {
  return gate.checks.filter((check) => !check.passed);
}

export function gateCheck(gate: PromotionGate, name: GateCheck["name"]): GateCheck | undefined {
  return gate.checks.find((check) => check.name === name);
}

/**
 * Failed checks of the preview gate (``confirmed=None`` on the server: every completed
 * shadow evaluation counts as reviewed, no hash is compared yet) that block the promote
 * dialog. Only a short shadow evaluation of a change that only narrows is left to the
 * dialog: the promoter may declare an emergency narrowing, which waives the wait (C6).
 */
export function blockingChecks(gate: PromotionGate, emergencyPossible: boolean): GateCheck[] {
  return failedChecks(gate).filter(
    (check) =>
      !(emergencyPossible && check.name === "shadow" && check.refusal === "shadow_insufficient"),
  );
}

/** An emergency narrowing is possible when the impact report shows losses only. */
export function emergencyPossible(impact: { wider: boolean; narrower: boolean } | undefined) {
  return impact !== undefined && !impact.wider && impact.narrower;
}

/** The version a rollback from the degraded PROD version would return to. */
export function rollbackTarget(domain: ConfigDomain): { from: number; to: number } | undefined {
  const to = domain.rollbackVersion ?? undefined;
  if (to === undefined || domain.prod == null || domain.prod.status !== "degraded") {
    return undefined;
  }
  return { from: domain.prod.version, to };
}

/** The steps a version offers, before the caller's role and the gate are considered. */
export function versionSteps(version: ConfigVersion): {
  deploy: boolean;
  approveOwner: boolean;
  promote: boolean;
  markDegraded: boolean;
} {
  return {
    deploy: version.status === "validated",
    approveOwner: version.status === "in_test" && version.wider === true,
    promote: version.status === "in_test",
    markDegraded: version.status === "in_prod",
  };
}

/** Everyone who wrote, deployed or contributed: none of them promotes (G5). */
export function ownStake(
  version: ConfigVersion,
  userId: string,
): "author" | "deployer" | undefined {
  if (version.authorId === userId || (version.contributorIds ?? []).includes(userId)) {
    return "author";
  }
  if (version.deployedBy === userId) return "deployer";
  return undefined;
}

import { useId } from "react";

import type { EntityViewProps } from "../entities";
import { useT } from "../i18n";
import { InAppLink, Severity } from "../ui";
import { userIdOf, userRiskHref } from "./paths";
import { uebaSummary, type ScoredBy, type UebaFactor } from "./score";
import styles from "./Ueba.module.css";

const TAGS = { 1: "h1", 2: "h2", 3: "h3", 4: "h4", 5: "h5", 6: "h6" } as const;
const FACTORS = new Set([
  "off_hours_activity",
  "bulk_downloads",
  "unusual_sign_in_location",
  "hr_signals",
  "malware_on_own_device",
]);
const REASONS = new Set([
  "no_flow",
  "ambiguous_flows",
  "run_failed",
  "no_record",
  "record_rejected",
  "skipped",
]);

function useScoredBy(scoredBy: ScoredBy): string {
  const t = useT();
  const simpleName = t("capability.simple.ueba");
  if (scoredBy.kind === "flow") {
    return t("ueba.view.byFlow", {
      simpleName,
      flowId: scoredBy.flowId,
      version: scoredBy.version,
    });
  }
  if (scoredBy.kind === "product") return t("ueba.view.byProduct", { source: scoredBy.source });
  if (scoredBy.reason === undefined) return t("ueba.view.byDefault", { simpleName });
  const reason = REASONS.has(scoredBy.reason) ? scoredBy.reason : "other";
  return t("ueba.view.byDefaultReason", { simpleName, reason: t(`ueba.reason.${reason}`) });
}

function FactorRow({ factor }: { factor: UebaFactor }) {
  const t = useT();
  const name = t(`ueba.factor.${FACTORS.has(factor.id) ? factor.id : "other"}`);
  let value: string;
  if (factor.status === "restricted") value = t("ueba.view.restricted");
  else if (factor.status === "unavailable") value = t("ueba.view.unavailable");
  else value = t("ueba.view.points", { points: factor.points ?? 0, max: factor.maxPoints });
  return (
    <li className={styles.factor} data-status={factor.status}>
      <span>{name}</span>
      <span className={styles.points}>{value}</span>
    </li>
  );
}

/**
 * The UEBA score of a user in the entity drawer (SM-010): score, band, verdict, the
 * factors, and who scored it (SIMPLE S6): "Scored by KNOTS Simple UEBA, flow simple-ueba
 * v1", or the KNOTS default with its reason, or the product in overlay mode. Restricted
 * factors (HR need-to-know) show only their name: the API never sends their values to a
 * reader without need-to-know, and the public score leaves them out.
 */
export function UebaScoreView({ entityId, attributes, headingLevel }: EntityViewProps) {
  const t = useT();
  const titleId = useId();
  const summary = uebaSummary(attributes);
  const scoredBy = useScoredBy(summary?.scoredBy ?? { kind: "default", reason: undefined });
  if (summary === undefined) return null;
  const login = userIdOf(entityId);
  const Tag = TAGS[headingLevel];
  return (
    <section className={styles.view} aria-labelledby={titleId}>
      <Tag id={titleId} className={styles.title}>
        {t("ueba.view.title")}
      </Tag>
      <dl className={styles.facts}>
        <dt>{t("ueba.view.scoreLabel")}</dt>
        <dd className={styles.score}>
          {t("ueba.view.score", { score: summary.score, max: summary.maxScore })}
        </dd>
        <dt>{t("ueba.view.bandLabel")}</dt>
        <dd data-band={summary.band}>
          <Severity level={summary.band} label={t(`ueba.band.${summary.band}`)} />
        </dd>
        {summary.verdict !== undefined && (
          <>
            <dt>{t("ueba.view.verdictLabel")}</dt>
            <dd>{t(`ueba.verdict.${summary.verdict}`)}</dd>
          </>
        )}
        {summary.peerGroup !== undefined && (
          <>
            <dt>{t("ueba.view.peerGroupLabel")}</dt>
            <dd>{summary.peerGroup}</dd>
          </>
        )}
      </dl>
      {summary.factors.length > 0 && (
        <ul className={styles.factors} aria-label={t("ueba.view.factorsLabel")}>
          {summary.factors.map((factor) => (
            <FactorRow key={factor.id} factor={factor} />
          ))}
        </ul>
      )}
      {!summary.complete && <p className={styles.muted}>{t("ueba.view.incomplete")}</p>}
      <p className={styles.provenance}>{scoredBy}</p>
      {login !== undefined ? (
        <InAppLink href={userRiskHref(login)}>{t("ueba.view.openRisk")}</InAppLink>
      ) : null}
    </section>
  );
}

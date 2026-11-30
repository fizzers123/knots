import { Link } from "@tanstack/react-router";

import { flowRoutePaths } from "../flows/paths";
import { useT } from "../i18n";
import { SEVERITIES, Severity } from "../ui";
import { mayOpenFlows } from "./access";
import styles from "./Decisions.module.css";
import { provenanceOf, provenanceText, visibleScore } from "./provenance";
import type { Decision } from "./types";

export interface DecisionProvenanceProps {
  decision: Decision;
  /** The caller's roles (`GET /me`): platform admins get a link to the flow version. */
  roles?: readonly string[] | undefined;
  /** Also show the verdict, the risk class and the score. */
  showOutcome?: boolean;
  /** Need-to-know topics the API already sent this reader in the clear (none by default). */
  needToKnow?: readonly string[];
}

/** The risk class as the kit's dot plus word; an unknown class stays plain text. */
function RiskValue({ risk }: { risk: string }) {
  const t = useT();
  const label = t(`decisions.risk.${risk}`);
  const level = SEVERITIES.find((candidate) => candidate === risk);
  return level === undefined ? <>{label}</> : <Severity level={level} label={label} />;
}

function Outcome({ decision, needToKnow }: { decision: Decision; needToKnow: readonly string[] }) {
  const t = useT();
  const verdict =
    decision.assessment?.verdict ?? decision.verdict?.verdict ?? decision.score?.verdict;
  const risk = decision.assessment?.riskClass;
  const score = decision.score == null ? undefined : visibleScore(decision.score, needToKnow);
  const detections = decision.detections?.length ?? 0;
  if (verdict === undefined && risk === undefined && score === undefined && detections === 0) {
    return null;
  }
  return (
    <>
      <dl className={styles.outcome} aria-label={t("decisions.outcome.label")}>
        {verdict === undefined ? null : (
          <div>
            <dt>{t("decisions.outcome.verdict")}</dt>
            <dd data-verdict={verdict}>{t(`decisions.verdict.${verdict}`)}</dd>
          </div>
        )}
        {risk === undefined ? null : (
          <div>
            <dt>{t("decisions.outcome.risk")}</dt>
            <dd data-risk={risk}>
              <RiskValue risk={risk} />
            </dd>
          </div>
        )}
        {score === undefined ? null : (
          <div>
            <dt>{t("decisions.outcome.score")}</dt>
            <dd>{t("decisions.outcome.scoreValue", { score: score.score })}</dd>
          </div>
        )}
        {detections === 0 ? null : (
          <div>
            <dt>{t("decisions.outcome.detectionsLabel")}</dt>
            <dd>{t("decisions.outcome.detections", { count: detections })}</dd>
          </div>
        )}
      </dl>
      {score !== undefined && score.withheld > 0 ? (
        <p className={styles.muted}>{t("decisions.outcome.withheld", { count: score.withheld })}</p>
      ) : null}
    </>
  );
}

/**
 * Who decided (SIMPLE S6): "Decided by KNOTS Simple UEBA, flow simple-ueba v3", the KNOTS
 * default and why, failed closed and why, or pending (S5). Plain text from the catalog;
 * platform admins also get a link to the flow version, everyone else reads plain text.
 * Canary decisions (`testing`) are never shown. With `showOutcome`, the verdict, the risk
 * class and the score are shown too; the score leaves out restricted factors the reader
 * does not hold (UEBA's HR signals, NFR-07).
 */
export function DecisionProvenance({
  decision,
  roles,
  showOutcome = false,
  needToKnow = [],
}: DecisionProvenanceProps) {
  const t = useT();
  if (decision.testing === true) return null;
  const provenance = provenanceOf(decision);
  const text = provenanceText(t, decision.point, provenance);
  const line = (
    <p
      className={styles.provenance}
      data-provenance={provenance.kind}
      {...(provenance.kind === "pending" ? { role: "status" } : {})}
    >
      <span>{text}</span>
      {provenance.kind === "flow" && mayOpenFlows(roles) ? (
        <Link
          to={flowRoutePaths.version}
          params={{ flowId: provenance.ref.flowId, version: String(provenance.ref.version) }}
        >
          {t("decisions.provenance.open", {
            flowId: provenance.ref.flowId,
            version: provenance.ref.version,
          })}
        </Link>
      ) : null}
    </p>
  );
  if (!showOutcome || provenance.kind === "pending") return line;
  return (
    <div className={styles.decision} data-decision-status={decision.status}>
      <Outcome decision={decision} needToKnow={needToKnow} />
      {line}
    </div>
  );
}

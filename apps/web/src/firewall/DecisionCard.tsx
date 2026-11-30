import { useId } from "react";

import type { HeadingLevel } from "../entities";
import { useT, type MessageParams, type Translate } from "../i18n";
import { bevelRaised } from "../styles/classes";
import { CidPlaceholder } from "../ticket/format";
import { SEVERITIES, Severity, type SeverityLevel } from "../ui";
import type { DecisionFinding, DecisionView } from "./decision";
import styles from "./Firewall.module.css";

export type DecisionTopic = "change" | "recertification";

function severityLevel(value: string): SeverityLevel | undefined {
  return SEVERITIES.find((level) => level === value);
}

/** A risk class or a finding's severity as the kit's dot plus word; unknown ones as text. */
function RiskBadge({ value }: { value: string }) {
  const t = useT();
  const level = severityLevel(value);
  const label = t(`firewall.risk.${value}`);
  return level === undefined ? (
    <span className={styles.severity}>{label}</span>
  ) : (
    <Severity level={level} label={label} />
  );
}

const TAGS = ["h1", "h2", "h3", "h4", "h5", "h6"] as const;
const OWN_KEY = /^firewall\.(change|recert)\.[a-z_]+$/;
const FALLBACK_KEY = /^decision\.fallback\.([a-z_]+)$/;

function params(t: Translate, finding: DecisionFinding): MessageParams {
  const values: Record<string, string | number> = {};
  for (const [key, value] of Object.entries(finding.fields)) {
    values[key] = typeof value === "boolean" ? String(value) : value;
  }
  if (typeof values.dimension === "string") {
    values.dimension = t(`firewall.dimension.${values.dimension}`);
  }
  return values;
}

export function findingText(t: Translate, finding: DecisionFinding): string {
  if (OWN_KEY.test(finding.messageKey)) return t(finding.messageKey, params(t, finding));
  const fallback = FALLBACK_KEY.exec(finding.messageKey);
  if (fallback !== null) {
    return t("firewall.decision.notAssessed", { reason: reasonText(t, fallback[1] ?? null) });
  }
  return t("firewall.decision.unknownFinding", { kind: finding.kind });
}

function reasonText(t: Translate, reason: string | null): string {
  return t(`firewall.decision.reason.${reason ?? "unknown"}`);
}

export function producerText(t: Translate, decision: DecisionView): string {
  if (decision.decidedBy !== null) {
    return t("firewall.decision.by", {
      name: t("capability.simple.firewall_policy"),
      flow: decision.decidedBy.flowId,
      version: decision.decidedBy.version,
    });
  }
  return t("firewall.decision.byDefault", { reason: reasonText(t, decision.fallbackReason) });
}

export interface DecisionCardProps {
  decision: DecisionView;
  topic: DecisionTopic;
  headingLevel: HeadingLevel;
}

/**
 * One firewall decision (SM-011): "Assessment pending", or the verdict, the risk, the
 * findings and who decided ("By KNOTS Simple Firewall Rule Management, flow
 * simple-firewall-risk v1", or the KNOTS default and why). Everything is plain text from
 * the catalog; a flow's fields only fill placeholders. SM-021 builds the full provenance.
 */
export function DecisionCard({ decision, topic, headingLevel }: DecisionCardProps) {
  const t = useT();
  const titleId = useId();
  const Title = TAGS[headingLevel - 1] ?? "h6";
  const Sub = TAGS[Math.min(headingLevel, 5)] ?? "h6";
  let body;
  if (decision.status === "pending") {
    body = (
      <div role="status">
        <p className={styles.pending}>{t("firewall.decision.pending")}</p>
        <p className={styles.muted}>{t(`firewall.decision.pendingHint.${topic}`)}</p>
      </div>
    );
  } else if (decision.status === "failed" || decision.verdict === null) {
    body = (
      <>
        <p className={styles.failed}>{t("firewall.decision.failed")}</p>
        <p className={styles.producer}>{producerText(t, decision)}</p>
      </>
    );
  } else {
    body = (
      <>
        <dl className={styles.summary}>
          <div>
            <dt>{t("firewall.decision.verdict")}</dt>
            <dd data-verdict={decision.verdict}>{t(`firewall.verdict.${decision.verdict}`)}</dd>
          </div>
          {decision.riskClass === null ? null : (
            <div>
              <dt>{t("firewall.decision.risk")}</dt>
              <dd data-risk={decision.riskClass}>
                <RiskBadge value={decision.riskClass} />
              </dd>
            </div>
          )}
        </dl>
        <Sub className={styles.subTitle}>{t("firewall.decision.findings")}</Sub>
        {decision.findings.length === 0 ? (
          <p className={styles.muted}>{t("firewall.decision.noFindings")}</p>
        ) : (
          <ul className={styles.findings}>
            {decision.findings.map((finding, index) => (
              <li key={`${finding.kind}-${index}`} data-severity={finding.severity}>
                <RiskBadge value={finding.severity} /> {findingText(t, finding)}
              </li>
            ))}
          </ul>
        )}
        <p className={styles.producer}>{producerText(t, decision)}</p>
      </>
    );
  }
  return (
    <section
      className={`${styles.panel} ${bevelRaised}`}
      aria-labelledby={titleId}
      data-decision-status={decision.status}
    >
      <Title id={titleId} className={styles.panelTitle}>
        {t(`firewall.decision.title.${topic}`)}
      </Title>
      {body}
      <p className={styles.muted}>
        {t(topic === "change" ? "firewall.decision.informs" : "firewall.decision.selectionInforms")}
      </p>
    </section>
  );
}

/**
 * Where the API withheld a change's assessment for this reader (the change record's
 * `maskedFields` names `attributes.assessment`, NFR-07, AN-109): its decision time would
 * give the ticket's masked dates away. The card keeps its title and shows the CID
 * placeholder, so a withheld assessment never reads as "not assessed".
 */
export function MaskedDecisionCard({
  topic,
  headingLevel,
}: {
  topic: DecisionTopic;
  headingLevel: HeadingLevel;
}) {
  const t = useT();
  const titleId = useId();
  const Title = TAGS[headingLevel - 1] ?? "h6";
  return (
    <section
      className={`${styles.panel} ${bevelRaised}`}
      aria-labelledby={titleId}
      data-decision-status="masked"
    >
      <Title id={titleId} className={styles.panelTitle}>
        {t(`firewall.decision.title.${topic}`)}
      </Title>
      <CidPlaceholder block />
    </section>
  );
}

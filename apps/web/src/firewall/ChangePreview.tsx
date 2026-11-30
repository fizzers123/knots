import { useId } from "react";

import type { HeadingLevel } from "../entities";
import { useT, type Translate } from "../i18n";
import { bevelRaised } from "../styles/classes";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import { DataTable, InAppLink, Severity, type SeverityLevel } from "../ui";
import styles from "./Firewall.module.css";
import type { ChangePreview as Preview, PathResult } from "./queries";

const TAGS = ["h1", "h2", "h3", "h4", "h5", "h6"] as const;
const FINDING_SEVERITY: Readonly<Record<string, SeverityLevel>> = {
  info: "low",
  warning: "medium",
  high: "high",
};
const RISKS: ReadonlySet<string> = new Set(["low", "medium", "high", "critical"]);

type Finding = Preview["risk"]["findings"][number];
type Touched = Preview["touchedRules"][number];
type Snapshot = Preview["current"];

function policyOf(preview: Preview, ruleId: string | null | undefined): number | string {
  const rule = preview.touchedRules.find((r) => r.ruleId === ruleId);
  return rule === undefined ? "?" : rule.policyId;
}

export function previewFindingText(t: Translate, preview: Preview, finding: Finding): string {
  const usage = preview.risk.usage;
  const about = { policyId: policyOf(preview, finding.ruleId) };
  switch (finding.kind) {
    case "overlap":
    case "shadowed_by":
    case "shadows":
      return t(`firewall.change.${finding.kind}`, about);
    case "conflict": {
      const other = preview.touchedRules.find((r) => r.ruleId === finding.ruleId);
      return t("firewall.change.conflict", { ...about, action: other?.action ?? "?" });
    }
    case "unused":
      return t("firewall.change.unused", { windowDays: usage.windowDays });
    case "blocks_traffic":
      return t("firewall.change.blocks_traffic", {
        affectedFlows: usage.affectedFlows ?? 0,
        affectedSources: usage.affectedSources?.length ?? 0,
        windowDays: usage.windowDays,
      });
    case "widens":
      return t("firewall.preview.widens");
    case "usage_unknown":
    case "rulebase_unknown":
    case "input_incomplete":
      return t(`firewall.change.${finding.kind}`);
    default:
      return t("firewall.decision.unknownFinding", { kind: finding.kind });
  }
}

function addresses(list: Snapshot["sourceAddresses"]): string {
  return list.map((a) => `${a.name} (${a.network})`).join(", ");
}

function Changes({ preview }: { preview: Preview }) {
  const t = useT();
  const { current, proposed } = preview;
  const rows: { key: string; before: string; after: string }[] = [];
  const sources = [addresses(current.sourceAddresses), addresses(proposed.sourceAddresses)];
  const destinations = [
    addresses(current.destinationAddresses),
    addresses(proposed.destinationAddresses),
  ];
  const services = [current.services.join(", "), proposed.services.join(", ")];
  for (const [key, [before, after]] of [
    ["sources", sources],
    ["destinations", destinations],
    ["services", services],
  ] as const) {
    if (before !== after) rows.push({ key, before: before ?? "", after: after ?? "" });
  }
  if (current.enabled !== proposed.enabled) {
    rows.push({
      key: "enabled",
      before: t(current.enabled ? "firewall.preview.on" : "firewall.preview.off"),
      after: t(proposed.enabled ? "firewall.preview.on" : "firewall.preview.off"),
    });
  }
  return (
    <dl className={styles.changes}>
      {rows.map((row) => (
        <div key={row.key} data-change={row.key}>
          <dt>{t(`firewall.preview.field.${row.key}`)}</dt>
          <dd>{t("firewall.preview.fromTo", { before: row.before, after: row.after })}</dd>
        </div>
      ))}
    </dl>
  );
}

export function pathText(t: Translate, result: PathResult, policyIds: Map<string, number>) {
  if (result.ruleId === null || result.ruleId === undefined) return t("firewall.path.implicitDeny");
  const rule = policyIds.get(result.ruleId) ?? result.ruleId;
  return t(result.reachable ? "firewall.path.allowedBy" : "firewall.path.deniedBy", { rule });
}

function Paths({ preview }: { preview: Preview }) {
  const t = useT();
  const policyIds = new Map(preview.touchedRules.map((r) => [r.ruleId, r.policyId]));
  if (preview.paths.length === 0)
    return <p className={styles.muted}>{t("firewall.preview.noPaths")}</p>;
  return (
    <DataTable label={t("firewall.preview.paths")} density="tight" stack>
      <thead>
        <tr>
          <th scope="col">{t("firewall.preview.col.source")}</th>
          <th scope="col">{t("firewall.preview.col.destination")}</th>
          <th scope="col">{t("firewall.preview.col.today")}</th>
          <th scope="col">{t("firewall.preview.col.after")}</th>
        </tr>
      </thead>
      <tbody>
        {preview.paths.map((path) => (
          <tr key={path.sourceIp} data-kept={path.kept}>
            <td data-label={t("firewall.preview.col.source")}>{path.sourceIp}</td>
            <td data-label={t("firewall.preview.col.destination")}>
              {t("firewall.preview.destination", { ip: path.destinationIp, port: path.port })}
            </td>
            <td data-label={t("firewall.preview.col.today")}>
              {pathText(t, path.before, policyIds)}
            </td>
            <td data-label={t("firewall.preview.col.after")} data-reachable={path.after.reachable}>
              {pathText(t, path.after, policyIds)}
            </td>
          </tr>
        ))}
      </tbody>
    </DataTable>
  );
}

/**
 * A rule's provenance: the request that created it, owner, team, next review, reason. A
 * reason or next review the API withheld for the reader (its `maskedFields`, NFR-07,
 * AN-113) shows the CID placeholder, decided from the list only, never "none".
 */
export function Provenance({ rule }: { rule: Pick<Touched, "orphaned" | "provenance"> }) {
  const t = useT();
  const provenance = rule.provenance;
  if (rule.orphaned || provenance === null || provenance === undefined) {
    return <p className={styles.warningText}>{t("firewall.preview.orphaned")}</p>;
  }
  const request = provenance.requestTicketId;
  return (
    <dl className={styles.provenance}>
      {request === null || request === undefined ? null : (
        <div>
          <dt>{t("firewall.preview.createdBy")}</dt>
          <dd>
            <InAppLink href={`/tickets/${encodeURIComponent(request)}`}>{request}</InAppLink>
          </dd>
        </div>
      )}
      <div>
        <dt>{t("firewall.preview.owner")}</dt>
        <dd>{provenance.businessOwnerId ?? t("firewall.preview.none")}</dd>
      </div>
      <div>
        <dt>{t("firewall.preview.team")}</dt>
        <dd>{provenance.technicalOwnerGroupId ?? t("firewall.preview.none")}</dd>
      </div>
      <div>
        <dt>{t("firewall.preview.nextReview")}</dt>
        <dd>
          {isMasked(provenance, "nextReviewAt") ? (
            <CidPlaceholder />
          ) : (
            (provenance.nextReviewAt?.slice(0, 10) ?? t("firewall.preview.none"))
          )}
        </dd>
      </div>
      {provenance.reason === "" ? null : (
        <div>
          <dt>{t("firewall.preview.reason")}</dt>
          <dd>{isMasked(provenance, "reason") ? <CidPlaceholder /> : provenance.reason}</dd>
        </div>
      )}
    </dl>
  );
}

export interface ChangePreviewProps {
  preview: Preview;
  headingLevel: HeadingLevel;
}

/**
 * The preview of a proposed rule change (FT-010), before it is submitted: what changes,
 * KNOTS' reference risk check with its findings, the paths before and after, and the
 * rules it touches with their provenance (request ticket, owner, team, next review).
 * Everything is catalog text; the API's fields only fill placeholders.
 */
export function ChangePreview({ preview, headingLevel }: ChangePreviewProps) {
  const t = useT();
  const titleId = useId();
  const Title = TAGS[headingLevel - 1] ?? "h6";
  const Sub = TAGS[Math.min(headingLevel, 5)] ?? "h6";
  const risk = preview.risk.riskClass;
  return (
    <section
      className={`${styles.panel} ${bevelRaised}`}
      aria-labelledby={titleId}
      data-testid="firewall-change-preview"
    >
      <Title id={titleId} className={styles.panelTitle}>
        {t("firewall.preview.title")}
      </Title>
      <p className={styles.muted}>{t("firewall.preview.nothingYet")}</p>

      <Sub className={styles.subTitle}>{t("firewall.preview.changes")}</Sub>
      <Changes preview={preview} />

      <Sub className={styles.subTitle}>{t("firewall.decision.risk")}</Sub>
      <p data-risk={risk}>
        {RISKS.has(risk) ? (
          <Severity level={risk as SeverityLevel} label={t(`firewall.risk.${risk}`)} />
        ) : (
          risk
        )}
      </p>
      {preview.risk.findings.length === 0 ? (
        <p className={styles.muted}>{t("firewall.decision.noFindings")}</p>
      ) : (
        <ul className={styles.findings} aria-label={t("firewall.decision.findings")}>
          {preview.risk.findings.map((finding, index) => {
            const level = FINDING_SEVERITY[finding.severity] ?? "high";
            return (
              <li key={`${finding.kind}-${index}`} data-finding={finding.kind}>
                <Severity level={level} label={t(`firewall.risk.${level}`)} />{" "}
                {previewFindingText(t, preview, finding)}
              </li>
            );
          })}
        </ul>
      )}
      <p className={styles.muted}>{t("firewall.preview.reference")}</p>

      <Sub className={styles.subTitle}>{t("firewall.preview.paths")}</Sub>
      <Paths preview={preview} />

      <Sub className={styles.subTitle}>{t("firewall.preview.touched")}</Sub>
      <ul className={styles.touched}>
        {preview.touchedRules.map((rule) => (
          <li key={rule.ruleId} data-rule={rule.ruleId}>
            <p className={styles.ruleName}>
              {t("firewall.preview.rule", { number: rule.policyId, name: rule.displayName })}
            </p>
            <Provenance rule={rule} />
          </li>
        ))}
      </ul>
    </section>
  );
}

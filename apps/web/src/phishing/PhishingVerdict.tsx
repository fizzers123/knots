import { useId } from "react";

import { Heading } from "../findings/shared";
import styles from "../findings/shared.module.css";
import { useT } from "../i18n";
import { Chip, type ChipTone } from "../ui";
import { findingKey, findingParams, suggestedTriage, type PhishingTriage } from "./verdict";

/** The verdict as the kit's chip; its words carry the meaning, the tone repeats it. */
const TONES = {
  malicious: "danger",
  suspicious: "warning",
  clean: "success",
  unknown: "neutral",
} as const satisfies Record<string, ChipTone>;

/**
 * The phishing triage verdict on a security report (SM-014): the verdict, who decided
 * it ("by KNOTS Simple Phishing Triage, flow simple-phishing-triage v1" or the KNOTS
 * default), its findings and the triage it suggests. Plain text only.
 */
export function PhishingVerdict({ triage }: { triage: PhishingTriage }) {
  const t = useT();
  const titleId = useId();
  const suggestion = suggestedTriage(triage);
  const verdict = triage.verdict ?? "unknown";
  return (
    <section aria-labelledby={titleId}>
      <Heading level={3} id={titleId}>
        {t("phishing.verdict.title")}
      </Heading>
      {triage.status === "pending" ? (
        <p role="status" className={styles.muted}>
          {t("phishing.verdict.pending")}
        </p>
      ) : triage.status === "failed" ? (
        <p className={styles.notice}>{t("phishing.verdict.failed")}</p>
      ) : (
        <>
          <p>
            <Chip tone={TONES[verdict]}>{t(`phishing.verdict.${verdict}`)}</Chip>{" "}
            <span className={styles.muted}>
              {triage.decidedBy != null
                ? t("phishing.verdict.byFlow", {
                    flowId: triage.decidedBy.flowId,
                    version: triage.decidedBy.version,
                  })
                : t("phishing.verdict.byDefault")}
            </span>
          </p>
          {triage.findings.length > 0 ? (
            <ul className={styles.list}>
              {triage.findings.map((finding, index) => (
                <li key={`${finding.kind}-${String(index)}`}>
                  {t(findingKey(finding), findingParams(finding))}
                </li>
              ))}
            </ul>
          ) : null}
          <p className={styles.hint}>
            {t(
              suggestion === null
                ? "phishing.suggest.none"
                : suggestion.kind === "convert"
                  ? "phishing.suggest.convert"
                  : "phishing.suggest.close",
            )}{" "}
            {t("phishing.verdict.hint")}
          </p>
        </>
      )}
    </section>
  );
}

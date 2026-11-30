import { useId } from "react";

import type { EntityViewProps } from "../entities";
import { useNow } from "../findings/shared";
import { useT } from "../i18n";
import { Chip } from "../ui";
import styles from "./Cti.module.css";
import { ctiOfAttributes } from "./model";
import { IndicatorFacts } from "./parts";

const TAGS = { 1: "h1", 2: "h2", 3: "h3", 4: "h4", 5: "h5", 6: "h6" } as const;

/**
 * The CTI attribute of an entity in the entity drawer (AN-036, ADR 0030 CT3): per CTI
 * instance (`cti.<instance>`, AN-032), each indicator naming the entity with its producer,
 * confidence, TLP, validity and whether it is active. A revoked or expired indicator stays
 * listed, inactive; an indicator its source restored is active again (Q8).
 */
export function CtiEntityView({ attributes, headingLevel }: EntityViewProps) {
  const t = useT();
  const titleId = useId();
  const now = useNow();
  const sources = ctiOfAttributes(attributes);
  if (sources.length === 0) return null;
  const Tag = TAGS[headingLevel];
  const Sub = TAGS[Math.min(headingLevel + 1, 6) as keyof typeof TAGS];
  return (
    <section className={styles.view} aria-labelledby={titleId}>
      <Tag id={titleId} className={styles.title}>
        {t("cti.entity.title")}
      </Tag>
      {sources.map((source) => (
        <div key={source.instanceId} className={styles.view}>
          <div className={styles.itemHead}>
            <Sub className={styles.subtitle}>
              {t("cti.entity.instance", { instanceId: source.instanceId })}
            </Sub>
            <Chip tone={source.active ? "danger" : "neutral"}>
              {source.active ? t("cti.entity.activeSummary") : t("cti.entity.inactiveSummary")}
            </Chip>
          </div>
          {source.indicators.length === 0 ? (
            <p className={styles.muted}>{t("cti.entity.none")}</p>
          ) : (
            <ul
              className={styles.list}
              aria-label={t("cti.entity.indicators", { instanceId: source.instanceId })}
            >
              {source.indicators.map((indicator) => (
                <li key={indicator.stixId} className={styles.item}>
                  <IndicatorFacts indicator={indicator} now={now} />
                </li>
              ))}
            </ul>
          )}
        </div>
      ))}
      <p className={styles.muted}>{t("cti.state.activeHint")}</p>
    </section>
  );
}

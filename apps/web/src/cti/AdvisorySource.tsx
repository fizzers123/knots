import { useQuery } from "@tanstack/react-query";
import { useId } from "react";

import { applicabilityQueryOptions } from "../advisories/api";
import findingStyles from "../findings/shared.module.css";
import { Heading } from "../findings/shared";
import { useT } from "../i18n";
import { bevelRaised } from "../styles/classes";
import type { TicketSlotProps } from "../ticket/slots";
import styles from "./Cti.module.css";
import { Time } from "./parts";

/**
 * The CTI source of an advisory (AN-036, ADR 0030 CT5; `source` of AN-033's
 * `getAdvisoryApplicability`): instance, collection, the report's STIX id and version, and
 * its producer. It reads the advisory panel's own query (same key, one request), so it
 * shows nothing until that answers and nothing for an advisory raised otherwise. The
 * applicability message ("no product was checked") stays in the advisory panel, as the API
 * returns it.
 */
export function AdvisorySource({ ticket }: TicketSlotProps) {
  const t = useT();
  const titleId = useId();
  const result = useQuery(applicabilityQueryOptions(ticket.id));
  const source = result.data?.source;
  if (source == null) return null;
  return (
    <section className={`${findingStyles.workPanel} ${bevelRaised}`} aria-labelledby={titleId}>
      <Heading level={2} id={titleId}>
        {t("cti.advisory.title")}
      </Heading>
      <p className={styles.muted}>{t("cti.advisory.intro")}</p>
      <dl className={styles.facts}>
        <dt>{t("cti.advisory.producer")}</dt>
        <dd>
          {source.producerName ?? (
            <span className={styles.muted}>
              {source.producerId == null ? t("cti.unknown") : t("cti.advisory.producerHidden")}
            </span>
          )}
        </dd>
        <dt>{t("cti.advisory.instance")}</dt>
        <dd className={styles.id}>{source.instanceId}</dd>
        <dt>{t("cti.advisory.collection")}</dt>
        <dd className={styles.id}>{source.collectionTitle ?? source.collectionId}</dd>
        <dt>{t("cti.advisory.report")}</dt>
        <dd className={styles.id}>{source.stixId}</dd>
        <dt>{t("cti.advisory.version")}</dt>
        <dd>
          <Time iso={source.version} />
        </dd>
      </dl>
    </section>
  );
}

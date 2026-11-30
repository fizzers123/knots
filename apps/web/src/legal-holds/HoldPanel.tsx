import { useQuery } from "@tanstack/react-query";
import { useId } from "react";

import { DateTime, Heading } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { mono } from "../styles/classes";
import { meQueryOptions } from "../ticket/queries";
import { ticketHoldsQueryOptions } from "./api";
import { HoldCard } from "./HoldCard";
import { readsHolds } from "./model";
import styles from "./LegalHolds.module.css";

export interface HoldBanner {
  id: string;
  since?: string | null | undefined;
  releaseRequested?: boolean | null | undefined;
}

/**
 * The legal hold panel on a held work item (ADR 0029 IR7, AN-025): the banner for every
 * reader of the work item (the hold's id, since when, whether a release waits: never Legal's
 * reference or reason), and for Legal and internal audit each hold in full with its tasks
 * and its release (`listLegalHolds` by work item). On an insider case the banner comes from
 * the case's `legalHoldIds`. A hold API failure degrades this panel only (NFR-12).
 */
export function HoldPanel({
  ticketId,
  banners,
}: {
  ticketId: string;
  banners: readonly HoldBanner[];
}) {
  const t = useT();
  const titleId = useId();
  const me = useQuery(meQueryOptions);
  const user = me.data?.user;
  const full = readsHolds(user);
  const holds = useQuery({
    ...ticketHoldsQueryOptions(ticketId),
    enabled: full && banners.length > 0,
  });
  if (banners.length === 0) return null;
  return (
    <section className={styles.banner} aria-labelledby={titleId} data-testid="legal-hold-panel">
      <Heading level={2} id={titleId}>
        {t("legal-holds.banner.title")}
      </Heading>
      <p>{t("legal-holds.banner.text")}</p>
      <ul className={styles.items} aria-label={t("legal-holds.title")}>
        {banners.map((banner) => (
          <li key={banner.id} className={styles.line}>
            <span className={mono}>{banner.id}</span>
            {banner.since != null ? (
              <span>
                {t("legal-holds.banner.since")} <DateTime iso={banner.since} />
              </span>
            ) : null}
            {banner.releaseRequested === true ? (
              <span>{t("legal-holds.banner.releasePending")}</span>
            ) : null}
          </li>
        ))}
      </ul>
      {full ? (
        holds.isError ? (
          <p role="alert" className={shared.fieldError}>
            {t("legal-holds.loadError")}
          </p>
        ) : holds.data === undefined ? null : (
          <div className={styles.list}>
            {holds.data.items.map((hold) => (
              <HoldCard key={hold.id} hold={hold} user={user} />
            ))}
          </div>
        )
      ) : null}
    </section>
  );
}

/** The holds of an insider case (its `legalHoldIds`): the same panel, ids only. */
export function CaseHolds({ ticketId, holdIds }: { ticketId: string; holdIds: readonly string[] }) {
  return <HoldPanel ticketId={ticketId} banners={holdIds.map((id) => ({ id }))} />;
}

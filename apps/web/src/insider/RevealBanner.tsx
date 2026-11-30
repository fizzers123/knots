import { useQuery } from "@tanstack/react-query";
import { useId } from "react";

import { formatDateTime, Heading } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useLocale, useT } from "../i18n";
import { useDisplayName } from "../shell/people";
import { mono } from "../styles/classes";
import { subjectQueryOptions, type InsiderCase } from "./api";
import styles from "./Insider.module.css";

type Grant = NonNullable<InsiderCase["reveal"]>;

/**
 * The reveal banner (ADR 0029 IR5, AN-025): "Revealed to you until … by … and …", for a
 * named reader of an active reveal only. It shows what `getCaseSubject` returns to that
 * reader, and nothing else of the subject; every other part of the page keeps the
 * pseudonym. Each read of the identity is one `insider.subject_read` audit record, so the
 * identity is fetched only here, and never kept after the page (gcTime 0).
 */
export function RevealBanner({ insiderCase, grant }: { insiderCase: InsiderCase; grant: Grant }) {
  const t = useT();
  const titleId = useId();
  const locale = useLocale();
  const name = useDisplayName();
  const subject = useQuery(subjectQueryOptions(insiderCase.ticketId));
  const [first = "", second = ""] = grant.approvedBy;
  return (
    <section className={styles.banner} aria-labelledby={titleId} data-testid="reveal-banner">
      <Heading level={2} id={titleId}>
        {t("insider.banner.title")}
      </Heading>
      <p>
        {t("insider.banner.text", {
          until: formatDateTime(grant.expiresAt, locale),
          first: name(first),
          second: name(second),
        })}
      </p>
      {subject.isPending ? (
        <p role="status" className={shared.muted}>
          {t("insider.banner.loading")}
        </p>
      ) : subject.data === undefined ? (
        <p role="alert" className={shared.muted}>
          {t("insider.banner.error")}
        </p>
      ) : (
        <dl className={styles.facts}>
          <dt>{t("insider.banner.name")}</dt>
          <dd>{subject.data.displayName}</dd>
          <dt>{t("insider.banner.user")}</dt>
          <dd className={mono}>{subject.data.userEntityId}</dd>
          <dt>{t("insider.field.legalEntity")}</dt>
          <dd>{subject.data.legalEntityId}</dd>
        </dl>
      )}
      <p className={shared.muted}>{t("insider.banner.audited")}</p>
    </section>
  );
}

import { useQuery } from "@tanstack/react-query";
import { useId } from "react";

import { DateTime, Heading } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { bevelRaised } from "../styles/classes";
import { Button } from "../ui";
import {
  downloadable,
  errorStatus,
  evidenceQueryOptions,
  insiderFileUrl,
  type EvidenceFile,
  type InsiderCase,
} from "./api";
import { EntityRef, PlainText } from "./parts";
import styles from "./Insider.module.css";

/**
 * The case's evidence (`getInsiderCaseEvidence`, IR4), for the owning team only (never the
 * auditor or a case role: the API answers 404, and the section is left out). Files carry a
 * download link only for a holder of a running reveal (`reveal` on the case, AN-061), named
 * by the pseudonymised file name the API sends (never a name the subject is known by);
 * signals and enrichment come pseudonymised, raw Bronze rows are a count.
 */
export function Evidence({ insiderCase: c }: { insiderCase: InsiderCase }) {
  const t = useT();
  const titleId = useId();
  const evidence = useQuery(evidenceQueryOptions(c.ticketId));
  if (errorStatus(evidence.error) === 404) return null;
  const data = evidence.data;
  const holder = c.reveal != null;
  return (
    <section
      className={`${shared.workPanel} ${bevelRaised}`}
      aria-labelledby={titleId}
      data-testid="insider-evidence"
    >
      <Heading level={2} id={titleId}>
        {t("insider.evidence.title")}
      </Heading>
      <p className={shared.muted}>{t("insider.evidence.intro")}</p>
      {evidence.isError ? (
        <div role="alert" className={shared.alert}>
          <p>{t("insider.evidence.error")}</p>
          <Button size="small" onClick={() => void evidence.refetch()}>
            {t("common.retry")}
          </Button>
        </div>
      ) : null}
      {data === undefined ? null : (
        <>
          <Heading level={3}>{t("insider.evidence.attachments")}</Heading>
          {(data.attachments ?? []).length === 0 ? (
            <p className={shared.muted}>{t("insider.evidence.noAttachments")}</p>
          ) : (
            <ul className={styles.items} aria-label={t("insider.evidence.attachments")}>
              {holder ? (
                <li className={shared.muted}>{t("insider.evidence.downloadNote")}</li>
              ) : null}
              {(data.attachments ?? []).map((file) => (
                <li key={file.id} className={styles.item}>
                  <span className={styles.line}>
                    <PlainText value={file.fileName} masked={file.masked} />
                    <span className={shared.muted}>
                      {t("insider.evidence.fileMeta", {
                        mediaType: file.mediaType,
                        size: file.sizeBytes,
                        scan: file.scanStatus,
                      })}
                    </span>
                  </span>
                  <FileDownload ticketId={c.ticketId} file={file} holder={holder} />
                </li>
              ))}
            </ul>
          )}
          <Heading level={3}>{t("insider.evidence.signals")}</Heading>
          {(data.signals ?? []).length === 0 ? (
            <p className={shared.muted}>{t("insider.evidence.noSignals")}</p>
          ) : (
            <ul className={styles.items} aria-label={t("insider.evidence.signals")}>
              {(data.signals ?? []).map((signal) => (
                <li key={signal.id} className={styles.item}>
                  <span className={styles.line}>
                    <PlainText value={signal.title} masked={signal.masked} />
                    <DateTime iso={signal.observedAt} />
                  </span>
                  <span className={shared.muted}>
                    {t("insider.evidence.signalMeta", {
                      sourceId: signal.sourceId,
                      kind: signal.kind,
                      severity: signal.severity,
                    })}
                  </span>
                  <span className={styles.line}>
                    {(signal.entityRefs ?? []).map((ref) => (
                      <EntityRef key={ref} refId={ref} insiderCase={c} />
                    ))}
                  </span>
                </li>
              ))}
            </ul>
          )}
          <Heading level={3}>{t("insider.evidence.sections")}</Heading>
          {(data.contextSections ?? []).length === 0 ? (
            <p className={shared.muted}>{t("insider.evidence.noSections")}</p>
          ) : (
            <ul className={styles.items} aria-label={t("insider.evidence.sections")}>
              {(data.contextSections ?? []).map((section) => (
                <li key={section.kind} className={styles.item}>
                  <span className={styles.line}>
                    <strong>{section.kind}</strong>
                    <span className={shared.muted}>{section.status}</span>
                    {section.source != null ? <span>{section.source}</span> : null}
                    <DateTime iso={section.fetchedAt} />
                  </span>
                  <pre className={styles.pre}>{JSON.stringify(section.data ?? {}, null, 2)}</pre>
                </li>
              ))}
            </ul>
          )}
          <p className={shared.muted}>
            {t("insider.evidence.bronze", { count: data.bronzeRows ?? 0 })}
          </p>
        </>
      )}
    </section>
  );
}

/** The link for a reveal holder, labelled with the pseudonymised name; a note for others. */
function FileDownload({
  ticketId,
  file,
  holder,
}: {
  ticketId: string;
  file: EvidenceFile;
  holder: boolean;
}) {
  const t = useT();
  if (!holder) return <span className={shared.muted}>{t("insider.evidence.noDownload")}</span>;
  if (!downloadable(file)) {
    return <span className={shared.muted}>{t("insider.evidence.notClean")}</span>;
  }
  return (
    <a
      href={insiderFileUrl(ticketId, file.id)}
      download={file.fileName}
      aria-label={t("insider.evidence.download", { fileName: file.fileName })}
      data-testid="insider-file-download"
    >
      {file.fileName}
    </a>
  );
}

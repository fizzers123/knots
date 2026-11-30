import { useQuery } from "@tanstack/react-query";

import { MarkdownHtml, previewQueryOptions } from "../activity";
import { useT } from "../i18n";
import { isMasked } from "./masked";
import { CidPlaceholder } from "./format";
import styles from "./TicketPage.module.css";
import type { Ticket } from "./types";

/** The server-rendered description, once the contract has the field (UX-0). */
function serverHtml(ticket: Ticket): string | undefined {
  if (!("descriptionHtml" in ticket)) return undefined;
  const html: unknown = ticket.descriptionHtml;
  return typeof html === "string" && html !== "" ? html : undefined;
}

/**
 * The work item's description as markdown. The server renders and sanitizes it (markdown-it
 * with HTML disabled, then nh3); MarkdownHtml sanitizes it again with DOMPurify (NFR-11).
 * `Ticket.descriptionHtml` is used when the contract carries it; until then the page asks
 * `POST /markdown/preview`, the same rendering the activity feed stores. While that answers,
 * or if it fails, the text is shown as plain text. A description the API masked
 * (`maskedFields`, AN-079) is never sent or rendered: the CID placeholder comes first (NFR-07).
 */
export function Description({ ticket }: { ticket: Ticket }) {
  const t = useT();
  const text = ticket.descriptionMd;
  const masked = isMasked(ticket, "descriptionMd");
  const html = masked ? undefined : serverHtml(ticket);
  const preview = useQuery({
    ...previewQueryOptions(text, ticket.id),
    enabled: !masked && html === undefined && text.trim() !== "",
    staleTime: 5 * 60_000,
  });

  if (masked) return <CidPlaceholder block />;
  if (text.trim() === "")
    return <p className={styles.muted}>{t("ticket.overview.noDescription")}</p>;
  const rendered = html ?? preview.data?.html;
  if (rendered === undefined) {
    return <p className={styles.description}>{text}</p>;
  }
  return <MarkdownHtml html={rendered} fallbackText={text} className={styles.markdown} />;
}

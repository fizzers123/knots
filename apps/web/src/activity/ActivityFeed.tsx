import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query";
import { ActivityFilter, type AttachmentUpload } from "@vibesoar/contracts-ts";
import { useId, useState } from "react";

import { useLocale, useT } from "../i18n";
import { ApiError } from "../shell/api";
import { visuallyHidden } from "../styles/classes";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import { Button, Chip, Window } from "../ui";
import styles from "./ActivityFeed.module.css";
import { activityQueryKey, activityQueryOptions, postComment, type ActivityEntry } from "./api";
import { CommentAttachments } from "./CommentAttachments";
import { MarkdownComposer } from "./MarkdownComposer";
import { MarkdownHtml } from "./MarkdownHtml";

const FILTERS: readonly ActivityFilter[] = Object.values(ActivityFilter);

export interface ActivityFeedProps {
  ticketId: string;
  /** False hides the composer, for example for auditors (read only). */
  canComment?: boolean;
  /** Heading level of the feed title inside the host page. */
  headingLevel?: 2 | 3;
}

/** The server's refusals of a comment's files (ADR 0023), each with its catalog text. */
const ATTACHMENT_CODES: Readonly<Record<string, string>> = {
  attachment_type_refused: "activity.attachments.server.typeRefused",
  attachment_too_large: "activity.attachments.server.tooLarge",
  attachment_reference_unknown: "activity.attachments.server.referenceUnknown",
  attachment_scanner_missing: "activity.attachments.server.scannerMissing",
};

/** The catalog key for a refused attachment (a code of ADR 0023), or `undefined`. */
export function attachmentErrorKey(error: unknown): string | undefined {
  if (!(error instanceof ApiError) || error.kind !== "http") return undefined;
  if (error.status === 413) return "activity.attachments.server.tooLarge";
  return error.code === undefined ? undefined : ATTACHMENT_CODES[error.code];
}

/** Maps a failed createComment to a message key of the catalog. */
export function commentErrorKey(error: unknown): string {
  if (error instanceof ApiError && error.kind === "http") {
    if (error.status === 429) return "activity.composer.rateLimited";
    if (error.status === 403) return "activity.composer.forbidden";
  }
  return attachmentErrorKey(error) ?? "activity.composer.error";
}

function initials(login: string): string {
  return login.slice(0, 2).toUpperCase();
}

function useDateFormat() {
  const locale = useLocale();
  const format = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" });
  return (iso: string) => format.format(new Date(iso));
}

function Time({ iso }: { iso: string }) {
  const formatDate = useDateFormat();
  return (
    <time dateTime={iso} className={styles.time}>
      {formatDate(iso)}
    </time>
  );
}

/**
 * When the entry was written, or the placeholder where its ticket masks its dates and the
 * entry's `maskedFields` names the time (AN-105). Decided from that list only.
 */
function EntryTime({ entry }: { entry: ActivityEntry }) {
  if (isMasked(entry, "createdAt")) {
    return (
      <span className={styles.time}>
        <CidPlaceholder />
      </span>
    );
  }
  return entry.createdAt === null ? null : <Time iso={entry.createdAt} />;
}

/** The "edited" marker; its tooltip names the time unless `maskedFields` withholds it. */
function Edited({ entry }: { entry: ActivityEntry }) {
  const t = useT();
  const formatDate = useDateFormat();
  if (isMasked(entry, "editedAt")) {
    return <span className={styles.edited}>{t("activity.edited")}</span>;
  }
  if (entry.editedAt == null) return null;
  return (
    <span
      className={styles.edited}
      title={t("activity.editedAt", { time: formatDate(entry.editedAt) })}
    >
      {t("activity.edited")}
    </span>
  );
}

/** A masked text (the entry's maskedFields, AN-083) is the placeholder, never the API's value. */
function SystemNote({ entry }: { entry: ActivityEntry }) {
  const t = useT();
  return (
    <li className={styles.note}>
      <span className={styles.noteMarker} aria-hidden="true" />
      <span className={visuallyHidden}>{t("activity.systemNote")}</span>
      {isMasked(entry, "textMd") ? (
        <span className={styles.noteText}>
          <CidPlaceholder />
        </span>
      ) : (
        <MarkdownHtml html={entry.html} fallbackText={entry.textMd} className={styles.noteText} />
      )}
      <EntryTime entry={entry} />
    </li>
  );
}

function Comment({ entry }: { entry: ActivityEntry }) {
  const t = useT();
  const author = entry.actorId ?? t("activity.system");
  const handle = entry.actorId === null ? author : `@${entry.actorId}`;
  return (
    <li className={styles.commentItem}>
      <article className={styles.comment} aria-label={t("activity.comment", { author: handle })}>
        <span className={styles.avatar} aria-hidden="true">
          {entry.actorId === null ? t("activity.systemInitials") : initials(entry.actorId)}
        </span>
        <div className={styles.card}>
          <header className={styles.cardHeader}>
            <span className={styles.handle}>{handle}</span>
            <EntryTime entry={entry} />
            <Edited entry={entry} />
            {entry.containsCid && <Chip tone="warning">{t("activity.restricted")}</Chip>}
          </header>
          {isMasked(entry, "textMd") ? (
            <div className={styles.body}>
              <CidPlaceholder block />
            </div>
          ) : (
            <MarkdownHtml
              html={entry.html}
              fallbackText={entry.textMd}
              className={styles.body}
              ticketId={entry.ticketId}
              attachments={entry.attachments}
            />
          )}
          {entry.attachments !== undefined && entry.attachments.length > 0 && (
            <CommentAttachments
              ticketId={entry.ticketId}
              attachments={entry.attachments}
              html={entry.html}
            />
          )}
        </div>
      </article>
    </li>
  );
}

/**
 * GitLab-style activity feed for any ticket type, as the "Activity" window (ADR 0020 U1):
 * system notes as compact lines, comments as cards, a filter (all, comments, history) in
 * the window's toolbar and the markdown composer.
 */
export function ActivityFeed({ ticketId, canComment = true, headingLevel = 2 }: ActivityFeedProps) {
  const t = useT();
  const baseId = useId();
  const queryClient = useQueryClient();
  const [filter, setFilter] = useState<ActivityFilter>("all");
  const query = useInfiniteQuery(activityQueryOptions(ticketId, filter));
  const entries = query.data?.pages.flatMap((page) => page.items) ?? [];

  const submit = async (textMd: string, attachments: AttachmentUpload[]) => {
    await postComment(ticketId, textMd, attachments);
    await queryClient.invalidateQueries({ queryKey: activityQueryKey(ticketId) });
  };

  const filters = (
    <div className={styles.top}>
      <fieldset className={styles.filter}>
        <legend className={visuallyHidden}>{t("activity.filter.label")}</legend>
        {FILTERS.map((name) => (
          <label key={name} className={styles.filterOption}>
            <input
              type="radio"
              name={`${baseId}-filter`}
              value={name}
              checked={filter === name}
              onChange={() => setFilter(name)}
              className={styles.filterInput}
            />
            <span>{t(`activity.filter.${name}`)}</span>
          </label>
        ))}
      </fieldset>
    </div>
  );

  return (
    <Window
      id="ticket.activity"
      title={t("activity.title")}
      icon="activity"
      headingLevel={headingLevel}
      actions={filters}
      {...(canComment ? { note: t("activity.keys") } : {})}
    >
      <div className={styles.feed} data-activity-feed="">
        {query.isPending ? (
          <p className={styles.muted} role="status">
            {t("common.loading")}
          </p>
        ) : query.isError && entries.length === 0 ? (
          <div className={styles.error} role="alert">
            <p>{t("activity.error")}</p>
            <Button onClick={() => void query.refetch()}>{t("common.retry")}</Button>
          </div>
        ) : entries.length === 0 ? (
          <p className={styles.muted}>{t(`activity.empty.${filter}`)}</p>
        ) : (
          <ol className={styles.list} aria-label={t("activity.title")}>
            {entries.map((entry) =>
              entry.kind === "comment" ? (
                <Comment key={entry.id} entry={entry} />
              ) : (
                <SystemNote key={entry.id} entry={entry} />
              ),
            )}
          </ol>
        )}

        {query.hasNextPage && (
          <Button disabled={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()}>
            {query.isFetchingNextPage ? t("activity.loadingMore") : t("activity.loadMore")}
          </Button>
        )}

        {canComment && (
          <MarkdownComposer
            ticketId={ticketId}
            onSubmit={submit}
            errorMessageKey={commentErrorKey}
          />
        )}
      </div>
    </Window>
  );
}

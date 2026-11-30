import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { createComment, schemas, type AttachmentUpload } from "@vibesoar/contracts-ts";
import { useCallback, useId, useLayoutEffect, useRef, useState, type FormEvent } from "react";

import {
  attachmentErrorKey,
  commentBody,
  CommentAttachments,
  ComposerAttachments,
  MarkdownHtml,
  removeReferences,
  unknownReferences,
  useAttachments,
} from "../activity";
import { hasBusinessRole } from "../home/policy";
import { meQueryOptions } from "../home/queries";
import { useT } from "../i18n";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import { Button, PageHeader, Window, type Crumb } from "../ui";
import {
  callPortal,
  MY_REQUESTS_KEY,
  myRequestQueryOptions,
  postReply,
  repliesQueryKey,
  repliesQueryOptions,
  type ActivityEntry,
  type MyRequest,
} from "./api";
import { ApprovalProgress } from "./ApprovalProgress";
import { portalCrumbs } from "./crumbs";
import { errorMessage, translateError } from "./errors";
import { checkFreeText, FREE_TEXT_MAX, type FieldError } from "./form";
import { stateKey, typeKey, useFormatDateTime } from "./format";
import { Outcome, RequestTitle } from "./MyRequestsPage";
import { PORTAL_PATHS } from "./paths";
import styles from "./Portal.module.css";
import { SodAssessment, sodPollInterval } from "./Sod";

/** Whether an entry belongs in the requester view the portal shows. */
export function isRequesterEntry(entry: ActivityEntry, portalOnly: boolean): boolean {
  if (entry.visibility === "requester") return true;
  return entry.kind === "system" && portalOnly;
}

/**
 * The entries oldest first. Where an entry's `maskedFields` names `createdAt` (the request's
 * dates are masked for the reader, AN-105), the API's order is kept: it is already the
 * feed's order, and a withheld time is no sort key.
 */
export function inFeedOrder(entries: readonly ActivityEntry[]): ActivityEntry[] {
  if (entries.some((entry) => isMasked(entry, "createdAt"))) return [...entries];
  return [...entries].sort((a, b) => (a.createdAt ?? "").localeCompare(b.createdAt ?? ""));
}

/** The reply also moves the request's `updatedAt`, in the list and the detail. */
async function refreshAfterReply(queryClient: QueryClient, ticketId: string): Promise<void> {
  await Promise.all([
    queryClient.invalidateQueries({ queryKey: repliesQueryKey(ticketId) }),
    queryClient.invalidateQueries({ queryKey: MY_REQUESTS_KEY }),
  ]);
}

function Replies({
  ticketId,
  selfId,
  portalOnly,
}: {
  ticketId: string;
  selfId: string | undefined;
  portalOnly: boolean;
}) {
  const t = useT();
  const formatDateTime = useFormatDateTime();
  const replies = useQuery(repliesQueryOptions(ticketId));
  if (replies.isPending) {
    return (
      <p role="status" className={styles.hint}>
        {t("common.loading")}
      </p>
    );
  }
  if (replies.isError) {
    return (
      <div role="alert" className={styles.errorBox}>
        <p>{translateError(t, errorMessage(replies.error))}</p>
        <Button onClick={() => void replies.refetch()}>{t("common.retry")}</Button>
      </div>
    );
  }
  const entries = inFeedOrder(
    replies.data.items.filter((entry) => isRequesterEntry(entry, portalOnly)),
  );
  if (entries.length === 0) return <p className={styles.hint}>{t("portal.detail.noReplies")}</p>;
  return (
    <ol className={styles.feed}>
      {entries.map((entry) => {
        const author =
          entry.actorId === null
            ? t("portal.detail.securityTeam")
            : entry.actorId === selfId
              ? t("portal.detail.you")
              : entry.actorId;
        return (
          <li
            key={entry.id}
            className={entry.kind === "comment" ? styles.reply : styles.systemNote}
          >
            <p className={styles.replyMeta}>
              {isMasked(entry, "createdAt") || entry.createdAt === null ? (
                <>
                  {entry.kind === "comment"
                    ? t("portal.detail.replyByWithheld", { author })
                    : t("portal.detail.updateWithheld")}{" "}
                  {isMasked(entry, "createdAt") ? <CidPlaceholder /> : null}
                </>
              ) : entry.kind === "comment" ? (
                t("portal.detail.replyBy", {
                  author,
                  when: formatDateTime(entry.createdAt, "dateTime"),
                })
              ) : (
                t("portal.detail.update", { when: formatDateTime(entry.createdAt, "dateTime") })
              )}
            </p>
            <MarkdownHtml
              html={entry.html}
              fallbackText={entry.textMd}
              ticketId={entry.ticketId}
              attachments={entry.attachments}
            />
            {entry.attachments !== undefined && entry.attachments.length > 0 && (
              <CommentAttachments
                ticketId={entry.ticketId}
                attachments={entry.attachments}
                html={entry.html}
              />
            )}
          </li>
        );
      })}
    </ol>
  );
}

/**
 * The reply box. `latestText` holds the text for the attachment callbacks, which run after
 * an await. A pasted or dropped image goes on its own line at the cursor (ADR 0023 A1).
 */
function ReplyBox({ ticketId }: { ticketId: string }) {
  const t = useT();
  const baseId = useId();
  const queryClient = useQueryClient();
  const [text, setText] = useState("");
  const [error, setError] = useState<FieldError | undefined>(undefined);
  const [sent, setSent] = useState(false);
  const latestText = useRef(text);
  useLayoutEffect(() => {
    latestText.current = text;
  }, [text]);
  const fieldRef = useRef<HTMLTextAreaElement>(null);
  const insertText = useCallback((markdown: string) => {
    const current = latestText.current;
    const field = fieldRef.current;
    const start = Math.min(field?.selectionStart ?? current.length, current.length);
    const end = Math.min(field?.selectionEnd ?? start, current.length);
    const before = current.slice(0, start);
    const after = current.slice(end);
    const lead = before === "" || before.endsWith("\n") ? "" : "\n";
    const trail = after === "" || after.startsWith("\n") ? "" : "\n";
    const value = `${before}${lead}${markdown}${trail}${after}`;
    latestText.current = value;
    setText(value);
  }, []);
  const onRemoved = useCallback((fileName: string) => {
    const value = removeReferences(latestText.current, fileName);
    latestText.current = value;
    setText(value);
  }, []);
  const attachments = useAttachments({ insertText, onRemoved });
  const send = useMutation({
    mutationFn: async (value: string) => {
      const uploads: AttachmentUpload[] = await attachments.encode();
      if (uploads.length === 0) return postReply(ticketId, value);
      return callPortal(
        createComment(ticketId, commentBody(value, uploads, "requester")),
        schemas.CreateCommentResponse,
      );
    },
    onSuccess: async () => {
      attachments.clear();
      setText("");
      setSent(true);
      await refreshAfterReply(queryClient, ticketId);
    },
    onError: (failure) => {
      const key = attachmentErrorKey(failure);
      setError(key === undefined ? errorMessage(failure) : { key });
    },
  });
  const fieldId = `${baseId}-reply`;
  const hintId = `${fieldId}-hint`;
  const counterId = `${fieldId}-counter`;
  const errorId = `${fieldId}-error`;
  const remaining = FREE_TEXT_MAX - text.length;

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (send.isPending) return;
    const problem = checkFreeText(text);
    setSent(false);
    if (problem !== undefined) {
      setError(problem);
      document.getElementById(fieldId)?.focus();
      return;
    }
    const unknown = unknownReferences(text, new Set(attachments.files.map((f) => f.fileName)));
    if (unknown.length > 0) {
      setError({
        key: "activity.attachments.referenceUnknown",
        params: { name: unknown[0] ?? "" },
      });
      document.getElementById(fieldId)?.focus();
      return;
    }
    if (attachments.checking) return;
    setError(undefined);
    send.mutate(text);
  };

  return (
    <Window id="portal.request.reply" title={t("portal.detail.replyTitle")} icon="activity">
      <form
        className={styles.form}
        onSubmit={onSubmit}
        noValidate
        aria-label={t("portal.detail.replyTitle")}
        {...attachments.dropHandlers}
      >
        <div className={styles.field}>
          <label htmlFor={fieldId} className={styles.label}>
            {t("portal.detail.replyLabel")}
          </label>
          <p id={hintId} className={styles.hint}>
            {t("portal.detail.replyHint")} {t("portal.freeText.markdownHint")}
          </p>
          <textarea
            ref={fieldRef}
            id={fieldId}
            className={styles.textarea}
            rows={5}
            value={text}
            aria-required="true"
            aria-invalid={error === undefined ? undefined : true}
            aria-describedby={[hintId, counterId, error === undefined ? "" : errorId]
              .filter(Boolean)
              .join(" ")}
            onChange={(event) => setText(event.target.value)}
            onPaste={attachments.onPaste}
          />
          <p
            id={counterId}
            className={remaining < 0 ? styles.counterOver : styles.counter}
            aria-live="polite"
          >
            {remaining < 0
              ? t("portal.freeText.over", { count: -remaining, max: FREE_TEXT_MAX })
              : t("portal.freeText.counter", { count: text.length, max: FREE_TEXT_MAX })}
          </p>
          {error !== undefined && (
            <p id={errorId} className={styles.fieldError} role="alert">
              {t(error.key, error.params)}
            </p>
          )}
        </div>
        <ComposerAttachments state={attachments} disabled={send.isPending} />
        <div className={styles.actions}>
          <Button type="submit" variant="primary" disabled={send.isPending}>
            {send.isPending ? t("portal.detail.sending") : t("portal.detail.send")}
          </Button>
          {sent && (
            <p role="status" className={styles.success}>
              {t("portal.detail.sent")}
            </p>
          )}
        </div>
      </form>
    </Window>
  );
}

/**
 * A date of the request, or the placeholder where its `maskedFields` names it (AN-093):
 * the API then withholds the value, so the page decides from the list, never from `null`.
 */
function RequestDate({
  item,
  field,
  term,
}: {
  item: MyRequest;
  field: "updatedAt" | "closedAt";
  term: "portal.requests.updated" | "portal.requests.closed";
}) {
  const t = useT();
  const formatDateTime = useFormatDateTime();
  const value = item[field];
  const masked = isMasked(item, field);
  if (!masked && value == null) return null;
  return (
    <div>
      <dt>{t(term)}</dt>
      <dd>{masked || value == null ? <CidPlaceholder /> : formatDateTime(value, "dateTime")}</dd>
    </div>
  );
}

/**
 * One of "My requests" in the requester view: its fields from `getMyRequest`, the replies
 * meant for the requester and the state changes, and a reply box. The page never asks for
 * the full work item, its context or its entities. Internal notes stay hidden even if an
 * answer carried one (defence in depth): a comment is shown only with the visibility
 * `requester`, and a system note only for a portal-only reader, whose feed the server
 * already limits to state changes (ADR 0012). Until the caller is known, system notes stay
 * hidden (the stricter view). Only a well-formed ID reaches the API, so the path cannot
 * point anywhere else.
 */
export function MyRequestPage({ ticketId }: { ticketId: string }) {
  const t = useT();
  const formatDateTime = useFormatDateTime();
  const me = useQuery(meQueryOptions);
  const valid = schemas.GetMyRequestParams.safeParse({ ticketId }).success;
  const request = useQuery({
    ...myRequestQueryOptions(ticketId),
    enabled: valid,
    refetchInterval: (query) => sodPollInterval(query.state.data),
  });
  const crumbs = (current: Crumb) =>
    portalCrumbs(t, { label: t("portal.requests.title"), href: PORTAL_PATHS.requests }, current);

  if (!valid) {
    return (
      <div className={styles.page}>
        <PageHeader
          breadcrumbs={crumbs({ label: t("portal.detail.errorTitle") })}
          title={t("portal.detail.errorTitle")}
        />
        <p role="alert">{t("portal.error.notFound")}</p>
      </div>
    );
  }
  if (request.isPending) {
    return (
      <div className={styles.page}>
        <PageHeader
          breadcrumbs={crumbs({ label: ticketId, mono: true })}
          title={t("portal.detail.loadingTitle")}
        />
        <p role="status" className={styles.hint}>
          {t("common.loading")}
        </p>
      </div>
    );
  }
  if (request.isError) {
    return (
      <div className={styles.page}>
        <PageHeader
          breadcrumbs={crumbs({ label: ticketId, mono: true })}
          title={t("portal.detail.errorTitle")}
        />
        <p role="alert">{translateError(t, errorMessage(request.error))}</p>
      </div>
    );
  }
  const item = request.data;
  const portalOnly = me.data !== undefined && !hasBusinessRole(me.data.user.roles);
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={crumbs({ label: item.ticketId, mono: true })}
        title={<RequestTitle item={item} />}
      />
      <div className={styles.detailGrid}>
        <div className={styles.detailSide}>
          <Window id="portal.request.details" title={t("portal.detail.window")} icon="summary">
            <dl className={styles.meta}>
              <div>
                <dt>{t("portal.requests.type")}</dt>
                <dd>{t(typeKey(item.type))}</dd>
              </div>
              <div>
                <dt>{t("portal.requests.state")}</dt>
                <dd>
                  <span className={styles.state}>{t(stateKey(item.state))}</span>
                </dd>
              </div>
              <div>
                <dt>{t("portal.requests.submitted")}</dt>
                <dd>{formatDateTime(item.createdAt, "dateTime")}</dd>
              </div>
              <RequestDate item={item} field="updatedAt" term="portal.requests.updated" />
              <RequestDate item={item} field="closedAt" term="portal.requests.closed" />
            </dl>
            <Outcome item={item} />
            <SodAssessment item={item} headingLevel={3} />
          </Window>
          <ApprovalProgress
            steps={item.approvalSteps}
            headingLevel={2}
            timesWithheld={isMasked(item, "approvalSteps.decidedAt")}
          />
        </div>
        <div className={styles.detailMain}>
          <Window
            id="portal.request.replies"
            title={t("portal.detail.replies")}
            icon="activity"
            initiallyActive
          >
            <p className={styles.hint}>{t("portal.detail.repliesHint")}</p>
            <Replies ticketId={item.ticketId} selfId={me.data?.user.id} portalOnly={portalOnly} />
          </Window>
          <ReplyBox ticketId={item.ticketId} />
        </div>
      </div>
    </div>
  );
}

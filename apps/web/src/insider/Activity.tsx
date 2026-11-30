import { useQuery } from "@tanstack/react-query";
import { useId, useState, type FormEvent } from "react";

import { MarkdownHtml } from "../activity";
import { DateTime, Heading } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { useDisplayName } from "../shell/people";
import { bevelRaised } from "../styles/classes";
import { Button, Chip } from "../ui";
import { activityQueryOptions, useComment, type ActivityEntry, type InsiderCase } from "./api";
import { takesEvidence } from "./model";
import { EntityRef, MaskedText, PlainText, Refusal, useOutage } from "./parts";
import styles from "./Insider.module.css";

/**
 * The case's activity (`listInsiderCaseActivity`, IR10), pseudonymised: system notes and
 * comments, the server's sanitized HTML sanitized again (DOMPurify, without images: the
 * attachment routes answer 404 for a case), files as metadata only. The owning team
 * comments through `addInsiderCaseComment` (no files, no mentions), never on a closed or
 * overdue case. The generic feed (`listActivity`) is never called for a case.
 */
export function Activity({
  insiderCase: c,
  mayComment,
}: {
  insiderCase: InsiderCase;
  mayComment: boolean;
}) {
  const t = useT();
  const titleId = useId();
  const activity = useQuery(activityQueryOptions(c.ticketId));
  const entries = activity.data?.items ?? [];
  return (
    <section
      className={`${shared.workPanel} ${bevelRaised}`}
      aria-labelledby={titleId}
      data-testid="insider-activity"
    >
      <Heading level={2} id={titleId}>
        {t("insider.activity.title")}
      </Heading>
      {activity.isError ? (
        <div role="alert" className={shared.alert}>
          <p>{t("insider.activity.error")}</p>
          <Button size="small" onClick={() => void activity.refetch()}>
            {t("common.retry")}
          </Button>
        </div>
      ) : activity.isPending ? null : entries.length === 0 ? (
        <p className={shared.muted}>{t("insider.activity.none")}</p>
      ) : (
        <ol className={styles.items} aria-label={t("insider.activity.title")}>
          {entries.map((entry) => (
            <Entry key={entry.id} entry={entry} insiderCase={c} />
          ))}
        </ol>
      )}
      {mayComment ? (
        takesEvidence(c) ? (
          <Composer ticketId={c.ticketId} />
        ) : (
          <p className={shared.muted}>{t("insider.activity.closed")}</p>
        )
      ) : null}
    </section>
  );
}

function Entry({ entry, insiderCase }: { entry: ActivityEntry; insiderCase: InsiderCase }) {
  const t = useT();
  const name = useDisplayName();
  const text = entry.textMd;
  return (
    <li className={styles.item} data-entry={entry.id}>
      <span className={styles.line}>
        <Chip tone={entry.kind === "comment" ? "accent" : "neutral"}>
          {t(entry.kind === "comment" ? "insider.activity.comment" : "insider.activity.system")}
        </Chip>
        {entry.actorId != null ? <span>{name(entry.actorId)}</span> : null}
        <DateTime iso={entry.createdAt} />
        {entry.entityRef != null ? (
          <EntityRef refId={entry.entityRef} insiderCase={insiderCase} />
        ) : null}
      </span>
      {entry.masked === true ? (
        <MaskedText block />
      ) : (
        <MarkdownHtml html={entry.html ?? ""} fallbackText={text} />
      )}
      {(entry.attachments ?? []).map((file) => (
        <span key={file.id} className={shared.muted}>
          <PlainText value={file.fileName} masked={file.masked} /> ·{" "}
          {t("insider.evidence.noDownload")}
        </span>
      ))}
    </li>
  );
}

function Composer({ ticketId }: { ticketId: string }) {
  const t = useT();
  const id = useId();
  const comment = useComment(ticketId);
  const { report } = useOutage();
  const [text, setText] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    if (text.trim() === "") return setProblem(t("insider.activity.empty"));
    comment.mutate(text, { onSuccess: () => setText(""), onError: report });
  };
  return (
    <form className={shared.form} onSubmit={submit} aria-label={t("insider.activity.comment")}>
      <label>
        <span className={shared.label}>{t("insider.activity.comment")}</span>
        <textarea
          className={shared.textarea}
          value={text}
          rows={4}
          aria-describedby={`${id}-hint`}
          onChange={(e) => setText(e.target.value)}
        />
      </label>
      <span id={`${id}-hint`} className={shared.hint}>
        {t("insider.activity.commentHint")}
      </span>
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      {comment.isError ? <Refusal error={comment.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" variant="primary" disabled={comment.isPending}>
          {comment.isPending ? t("insider.saving") : t("insider.activity.submit")}
        </Button>
      </div>
    </form>
  );
}

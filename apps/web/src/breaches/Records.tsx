import { useQuery } from "@tanstack/react-query";
import { Fragment, useId, useState, type FormEvent } from "react";

import {
  DateTime,
  fromLocalInputValue,
  Heading,
  toLocalInputValue,
  UserRef,
} from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { isMasked } from "../ticket/masked";
import { CidPlaceholder } from "../ticket/format";
import type { Ticket } from "../ticket/types";
import { Button } from "../ui";
import {
  draftsQueryOptions,
  noticesQueryOptions,
  obligationsQueryOptions,
  regimesQueryOptions,
  useCreateDraft,
  useCreateNotice,
  useDecideDraft,
  useDecideNotice,
  useRecordNoticeSent,
  type Draft,
  type Notice,
  type Vocabularies,
} from "./api";
import styles from "./Breaches.module.css";
import { ruleName } from "./model";
import { Hash, PlainText, Refusal, StatusChip } from "./parts";

const CHANNELS = ["letter", "e_banking_message", "email", "public_announcement"] as const;
const SECTIONS = ["breach_type", "consequences", "measures", "contact"] as const;
const TEXT_MAX = 20_000;
const NOTE_MAX = 2000;
const REFERENCE_MAX = 200;

type MayDecide = (excluded: readonly (string | null | undefined)[]) => boolean;

function Decide({
  pending,
  onDecide,
  approveLabel,
}: {
  pending: boolean;
  onDecide: (decision: "approve" | "reject", note: string) => void;
  approveLabel: string;
}) {
  const t = useT();
  const [note, setNote] = useState("");
  return (
    <div className={shared.form}>
      <label>
        <span className={shared.label}>{t("breaches.decision.note")}</span>
        <textarea
          className={shared.textarea}
          rows={2}
          maxLength={NOTE_MAX}
          value={note}
          onChange={(e) => setNote(e.target.value)}
        />
      </label>
      <div className={shared.actions}>
        <Button variant="primary" disabled={pending} onClick={() => onDecide("approve", note)}>
          {approveLabel}
        </Button>
        <Button disabled={pending} onClick={() => onDecide("reject", note)}>
          {t("breaches.decision.reject")}
        </Button>
      </div>
    </div>
  );
}

/**
 * Who decided a draft or a notice, and when; the time is the CID placeholder where the
 * breach masks its dates and the record's `maskedFields` names `decidedAt` (AN-107).
 */
function Decided({
  by,
  at,
  atMasked,
}: {
  by: string | null | undefined;
  at: string | null | undefined;
  atMasked: boolean;
}) {
  const t = useT();
  if (by == null) return null;
  return (
    <p className={shared.muted}>
      {t("breaches.record.decidedBy")} <UserRef userId={by} />{" "}
      {atMasked ? <CidPlaceholder /> : <DateTime iso={at} />}
    </p>
  );
}

/**
 * The authority drafts of a breach (AN-014, ADR 0028 PD3), each with its four-eyes: a person
 * who works the breach writes it, an approver of the controller's DPO team who did not write
 * it approves it, bound to the hash the list gave. A draft written from an older revision has
 * lapsed; a changed or lapsed one answers 409 and the list reloads, nothing is resubmitted.
 */
export function DraftsSection({
  ticket,
  works,
  mayDecide,
}: {
  ticket: Ticket;
  works: boolean;
  mayDecide: MayDecide;
}) {
  const t = useT();
  const titleId = useId();
  const drafts = useQuery(draftsQueryOptions(ticket.id));
  const decide = useDecideDraft(ticket.id);
  const [writing, setWriting] = useState(false);
  const open = ticket.state !== "closed";
  return (
    <section className={styles.section} aria-labelledby={titleId} data-testid="breach-drafts">
      <div className={shared.panelHeader}>
        <Heading level={3} id={titleId}>
          {t("breaches.draft.title")}
        </Heading>
        {works && open && !writing ? (
          <Button size="small" onClick={() => setWriting(true)}>
            {t("breaches.draft.write")}
          </Button>
        ) : null}
      </div>
      <p className={shared.muted}>{t("breaches.draft.intro")}</p>
      {writing ? <DraftForm ticketId={ticket.id} onClose={() => setWriting(false)} /> : null}
      {decide.isError ? <Refusal error={decide.error} /> : null}
      {drafts.isPending ? (
        <p role="status" className={shared.muted}>
          {t("common.loading")}
        </p>
      ) : drafts.isError ? (
        <Refusal error={drafts.error} />
      ) : drafts.data.length === 0 ? (
        <p>{t("breaches.draft.none")}</p>
      ) : (
        <ul className={styles.records}>
          {drafts.data.map((draft) => (
            <li key={draft.id} className={shared.row} data-draft={draft.id}>
              <DraftItem
                draft={draft}
                canDecide={draft.status === "pending" && open && mayDecide([draft.authorId])}
                deciding={decide.isPending}
                onDecide={(decision, note) =>
                  decide.mutate({ id: draft.id, body: { decision, note, sha256: draft.sha256 } })
                }
              />
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function DraftItem({
  draft,
  canDecide,
  deciding,
  onDecide,
}: {
  draft: Draft;
  canDecide: boolean;
  deciding: boolean;
  onDecide: (decision: "approve" | "reject", note: string) => void;
}) {
  const t = useT();
  const regimes = useQuery(regimesQueryOptions);
  const regime = regimes.data?.find((r) => r.id === draft.regimeId);
  return (
    <>
      <p className={shared.clockLine}>
        <strong>
          {regime?.name ?? draft.regimeId}: {ruleName(regime, draft.ruleId)}
        </strong>
        <StatusChip status={draft.status} />
        <span className={shared.muted}>
          {t("breaches.revision", { revision: draft.assessmentRevision })}
        </span>
      </p>
      <p className={shared.muted}>
        {t("breaches.record.writtenBy")} <UserRef userId={draft.authorId} />{" "}
        <DateTime iso={draft.createdAt} /> · <Hash sha256={draft.sha256} />
        {draft.cidRemoved ? <> · {t("breaches.draft.cidRemoved")}</> : null}
      </p>
      {isMasked(draft, "textMd") ? (
        <CidPlaceholder block />
      ) : (
        <pre className={styles.pre}>{draft.textMd}</pre>
      )}
      <Decided by={draft.decidedBy} at={draft.decidedAt} atMasked={isMasked(draft, "decidedAt")} />
      {draft.status === "lapsed" ? (
        <p className={shared.muted}>{t("breaches.record.lapsed")}</p>
      ) : null}
      {canDecide ? (
        <Decide
          pending={deciding}
          onDecide={onDecide}
          approveLabel={t("breaches.decision.approve")}
        />
      ) : null}
    </>
  );
}

function DraftForm({ ticketId, onClose }: { ticketId: string; onClose: () => void }) {
  const t = useT();
  const obligations = useQuery(obligationsQueryOptions(ticketId));
  const regimes = useQuery(regimesQueryOptions);
  const create = useCreateDraft(ticketId);
  const choices = (obligations.data ?? []).filter((o) => o.assessment.status !== "not_applicable");
  const [regimeId, setRegimeId] = useState("");
  const [ruleId, setRuleId] = useState("");
  const [text, setText] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const chosen = choices.find((o) => o.regimeId === regimeId);
  const regime = regimes.data?.find((r) => r.id === regimeId);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    if (regimeId === "" || ruleId === "") return setProblem(t("breaches.draft.ruleRequired"));
    if (text.trim() === "") return setProblem(t("breaches.draft.textRequired"));
    create.mutate({ regimeId, ruleId, textMd: text }, { onSuccess: onClose });
  };

  return (
    <form className={shared.form} onSubmit={submit} aria-label={t("breaches.draft.write")}>
      <div className={shared.grid}>
        <label>
          <span className={shared.label}>{t("breaches.draft.regime")}</span>
          <select
            className={shared.select}
            value={regimeId}
            onChange={(e) => {
              setRegimeId(e.target.value);
              setRuleId("");
            }}
          >
            <option value="">{t("breaches.choose")}</option>
            {choices.map((o) => (
              <option key={o.regimeId} value={o.regimeId}>
                {regimes.data?.find((r) => r.id === o.regimeId)?.name ?? o.regimeId}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span className={shared.label}>{t("breaches.draft.rule")}</span>
          <select
            className={shared.select}
            value={ruleId}
            onChange={(e) => setRuleId(e.target.value)}
          >
            <option value="">{t("breaches.choose")}</option>
            {(chosen?.deadlines ?? []).map((d) => (
              <option key={d.ruleId} value={d.ruleId}>
                {ruleName(regime, d.ruleId)}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div>
        <label>
          <span className={shared.label}>{t("breaches.draft.text")}</span>
          <textarea
            className={shared.textarea}
            rows={8}
            maxLength={TEXT_MAX}
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
        </label>
        <span className={shared.hint}>{t("breaches.draft.textHint")}</span>
      </div>
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      {create.isError ? <Refusal error={create.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" variant="primary" disabled={create.isPending}>
          {create.isPending ? t("breaches.saving") : t("breaches.draft.save")}
        </Button>
        <Button onClick={onClose}>{t("breaches.cancel")}</Button>
      </div>
    </form>
  );
}

/**
 * The data-subject notices of a breach (AN-014, ADR 0028 PD3), with the same four-eyes as the
 * drafts: written by a person who works the breach, approved by another member of the
 * controller's DPO team, bound to the hash the list gave; a changed or lapsed one answers 409
 * and the list reloads. KNOTS never sends a notice and never holds the recipients: it records
 * the channel, the count, the time and the reference.
 */
export function NoticesSection({
  ticket,
  works,
  vocabularies,
  mayDecide,
}: {
  ticket: Ticket;
  works: boolean;
  vocabularies: Vocabularies | undefined;
  mayDecide: MayDecide;
}) {
  const t = useT();
  const titleId = useId();
  const notices = useQuery(noticesQueryOptions(ticket.id));
  const decide = useDecideNotice(ticket.id);
  const [writing, setWriting] = useState(false);
  const open = ticket.state !== "closed";
  return (
    <section className={styles.section} aria-labelledby={titleId} data-testid="breach-notices">
      <div className={shared.panelHeader}>
        <Heading level={3} id={titleId}>
          {t("breaches.notice.title")}
        </Heading>
        {works && open && !writing && vocabularies !== undefined ? (
          <Button size="small" onClick={() => setWriting(true)}>
            {t("breaches.notice.write")}
          </Button>
        ) : null}
      </div>
      <p className={shared.muted}>{t("breaches.notice.intro")}</p>
      {writing && vocabularies !== undefined ? (
        <NoticeForm
          ticketId={ticket.id}
          vocabularies={vocabularies}
          onClose={() => setWriting(false)}
        />
      ) : null}
      {decide.isError ? <Refusal error={decide.error} /> : null}
      {notices.isPending ? (
        <p role="status" className={shared.muted}>
          {t("common.loading")}
        </p>
      ) : notices.isError ? (
        <Refusal error={notices.error} />
      ) : notices.data.length === 0 ? (
        <p>{t("breaches.notice.none")}</p>
      ) : (
        <ul className={styles.records}>
          {notices.data.map((notice) => (
            <li key={notice.id} className={shared.row} data-notice={notice.id}>
              <NoticeItem
                ticketId={ticket.id}
                notice={notice}
                vocabularies={vocabularies}
                works={works && open}
                canDecide={notice.status === "pending" && open && mayDecide([notice.authorId])}
                deciding={decide.isPending}
                onDecide={(decision, note) =>
                  decide.mutate({ id: notice.id, body: { decision, note, sha256: notice.sha256 } })
                }
              />
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function NoticeItem({
  ticketId,
  notice,
  vocabularies,
  works,
  canDecide,
  deciding,
  onDecide,
}: {
  ticketId: string;
  notice: Notice;
  vocabularies: Vocabularies | undefined;
  works: boolean;
  canDecide: boolean;
  deciding: boolean;
  onDecide: (decision: "approve" | "reject", note: string) => void;
}) {
  const t = useT();
  const [recording, setRecording] = useState(false);
  const template = vocabularies?.noticeTemplates.find((tpl) => tpl.id === notice.templateId);
  const given = new Set(notice.sections.map((s) => s.section));
  const missing = SECTIONS.filter((s) => !given.has(s));
  return (
    <>
      <p className={shared.clockLine}>
        <strong>{template?.name ?? notice.templateId}</strong>
        <StatusChip status={notice.status} />
        <span className={shared.muted}>
          {t("breaches.revision", { revision: notice.assessmentRevision })}
        </span>
      </p>
      <p className={shared.muted}>
        {t("breaches.record.writtenBy")} <UserRef userId={notice.authorId} />{" "}
        <DateTime iso={notice.createdAt} /> · <Hash sha256={notice.sha256} />
      </p>
      <dl className={shared.facts}>
        {notice.sections.map((s) => (
          <Fragment key={s.section}>
            <dt>
              {template?.sections.find((ts) => ts.section === s.section)?.heading ??
                t(`breaches.section.${s.section}`)}
            </dt>
            <dd>
              <PlainText value={s.textMd} masked={isMasked(notice, "sections.textMd")} block />
            </dd>
          </Fragment>
        ))}
      </dl>
      {missing.length > 0 ? (
        <p role="note" className={shared.fieldError}>
          {t("breaches.notice.missing", {
            sections: missing.map((s) => t(`breaches.section.${s}`)).join(", "),
          })}
        </p>
      ) : null}
      <Decided
        by={notice.decidedBy}
        at={notice.decidedAt}
        atMasked={isMasked(notice, "decidedAt")}
      />
      {notice.status === "lapsed" ? (
        <p className={shared.muted}>{t("breaches.record.lapsed")}</p>
      ) : null}
      {notice.sent != null ? (
        <p data-testid="notice-sent">
          {t("breaches.notice.sentLine", {
            count: notice.sent.recipientCount,
            channel: t(`breaches.channel.${notice.sent.channel}`),
          })}{" "}
          <DateTime iso={notice.sent.sentAt} /> · {t("breaches.notice.reference")}{" "}
          <PlainText
            value={notice.sent.mailingReference}
            masked={isMasked(notice, "sent.mailingReference")}
          />
          {notice.confirmedBy == null ? null : (
            <>
              {" "}
              · {t("breaches.notice.confirmedBy")} <UserRef userId={notice.confirmedBy} />
            </>
          )}
        </p>
      ) : null}
      {canDecide && missing.length === 0 ? (
        <Decide
          pending={deciding}
          onDecide={onDecide}
          approveLabel={t("breaches.decision.approve")}
        />
      ) : null}
      {works && notice.status === "approved" && notice.sent == null && !recording ? (
        <Button size="small" onClick={() => setRecording(true)}>
          {t("breaches.notice.recordSent")}
        </Button>
      ) : null}
      {recording ? (
        <SentForm
          ticketId={ticketId}
          noticeId={notice.id}
          approvedAt={notice.decidedAt}
          onClose={() => setRecording(false)}
        />
      ) : null}
    </>
  );
}

function NoticeForm({
  ticketId,
  vocabularies,
  onClose,
}: {
  ticketId: string;
  vocabularies: Vocabularies;
  onClose: () => void;
}) {
  const t = useT();
  const create = useCreateNotice(ticketId);
  const templates = vocabularies.noticeTemplates;
  const [templateId, setTemplateId] = useState(
    templates.length === 1 ? (templates[0]?.id ?? "") : "",
  );
  const [texts, setTexts] = useState<Record<string, string>>({});
  const [problem, setProblem] = useState<string | null>(null);
  const template = templates.find((tpl) => tpl.id === templateId);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    if (template === undefined) return setProblem(t("breaches.notice.templateRequired"));
    const sections = template.sections
      .map((s) => ({ section: s.section, textMd: (texts[s.section] ?? "").trim() }))
      .filter((s) => s.textMd !== "");
    if (sections.length === 0) return setProblem(t("breaches.notice.textRequired"));
    create.mutate({ templateId: template.id, sections }, { onSuccess: onClose });
  };

  return (
    <form className={shared.form} onSubmit={submit} aria-label={t("breaches.notice.write")}>
      <label>
        <span className={shared.label}>{t("breaches.notice.template")}</span>
        <select
          className={shared.select}
          value={templateId}
          onChange={(e) => setTemplateId(e.target.value)}
        >
          <option value="">{t("breaches.choose")}</option>
          {templates.map((tpl) => (
            <option key={tpl.id} value={tpl.id}>
              {tpl.name}
            </option>
          ))}
        </select>
      </label>
      {(template?.sections ?? []).map((s) => (
        <div key={s.section}>
          <label>
            <span className={shared.label}>{s.heading}</span>
            <textarea
              className={shared.textarea}
              rows={3}
              maxLength={TEXT_MAX}
              value={texts[s.section] ?? ""}
              onChange={(e) => setTexts((all) => ({ ...all, [s.section]: e.target.value }))}
            />
          </label>
          <span className={shared.hint}>{s.guidance}</span>
        </div>
      ))}
      <p className={shared.hint}>{t("breaches.notice.allSections")}</p>
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      {create.isError ? <Refusal error={create.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" variant="primary" disabled={create.isPending}>
          {create.isPending ? t("breaches.saving") : t("breaches.notice.save")}
        </Button>
        <Button onClick={onClose}>{t("breaches.cancel")}</Button>
      </div>
    </form>
  );
}

const MINUTE_MS = 60_000;

/** The approval time in milliseconds, or undefined when the notice names none. */
function approvalMs(approvedAt: string | null | undefined): number | undefined {
  if (approvedAt == null) return undefined;
  const ms = Date.parse(approvedAt);
  return Number.isNaN(ms) ? undefined : ms;
}

/**
 * The default of "Sent at" (AN-041). The field has minute precision, so the current minute
 * (rounded down) can lie before an approval made in the same minute, which the API refuses
 * (`sent_before_approval`). The default is the current minute unless that is before the
 * approval; then it is the approval's minute rounded up, never earlier than the approval
 * (at most one minute ahead, well inside the API's clock skew for `in_the_future`).
 */
function defaultSentAt(now: number, approved: number | undefined): string {
  const current = Math.floor(now / MINUTE_MS) * MINUTE_MS;
  if (approved === undefined || current >= approved) return toLocalInputValue(current);
  return toLocalInputValue(Math.ceil(approved / MINUTE_MS) * MINUTE_MS);
}

function SentForm({
  ticketId,
  noticeId,
  approvedAt,
  onClose,
}: {
  ticketId: string;
  noticeId: string;
  /** The notice's approval (`decidedAt`): the sending is never earlier (the API's rule). */
  approvedAt: string | null | undefined;
  onClose: () => void;
}) {
  const t = useT();
  const record = useRecordNoticeSent(ticketId);
  const approved = approvalMs(approvedAt);
  const hintId = useId();
  const [channel, setChannel] = useState<(typeof CHANNELS)[number]>("letter");
  const [count, setCount] = useState("");
  const [sentAt, setSentAt] = useState(() => defaultSentAt(Date.now(), approved));
  const [reference, setReference] = useState("");
  const [problem, setProblem] = useState<string | null>(null);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    const at = fromLocalInputValue(sentAt);
    const recipients = /^\d{1,10}$/.test(count.trim()) ? Number(count.trim()) : NaN;
    if (!(recipients >= 1)) return setProblem(t("breaches.notice.countRequired"));
    if (at === undefined) return setProblem(t("breaches.notice.timeRequired"));
    const sentBeforeApproval = approved !== undefined && Date.parse(at) < approved;
    if (sentBeforeApproval) {
      return setProblem(t("breaches.error.sent_before_approval"));
    }
    if (reference.trim() === "" || /[\r\n]/.test(reference)) {
      return setProblem(t("breaches.notice.referenceRequired"));
    }
    record.mutate(
      {
        id: noticeId,
        body: {
          channel,
          recipientCount: recipients,
          sentAt: at,
          mailingReference: reference.trim(),
        },
      },
      { onSuccess: onClose },
    );
  };

  return (
    <form className={shared.form} onSubmit={submit} aria-label={t("breaches.notice.recordSent")}>
      <p className={shared.muted}>{t("breaches.notice.sentIntro")}</p>
      <div className={shared.grid}>
        <label>
          <span className={shared.label}>{t("breaches.notice.channel")}</span>
          <select
            className={shared.select}
            value={channel}
            onChange={(e) => {
              const found = CHANNELS.find((c) => c === e.target.value);
              if (found !== undefined) setChannel(found);
            }}
          >
            {CHANNELS.map((c) => (
              <option key={c} value={c}>
                {t(`breaches.channel.${c}`)}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span className={shared.label}>{t("breaches.notice.count")}</span>
          <input
            className={shared.input}
            inputMode="numeric"
            value={count}
            onChange={(e) => setCount(e.target.value)}
          />
        </label>
        <div>
          <label>
            <span className={shared.label}>{t("breaches.notice.sentAt")}</span>
            <input
              className={shared.input}
              type="datetime-local"
              value={sentAt}
              aria-describedby={approved === undefined ? undefined : hintId}
              onChange={(e) => setSentAt(e.target.value)}
            />
          </label>
          {approvedAt != null && approved !== undefined ? (
            <span id={hintId} className={shared.hint}>
              {t("breaches.notice.notBeforeApproval")} <DateTime iso={approvedAt} />
            </span>
          ) : null}
        </div>
        <label>
          <span className={shared.label}>{t("breaches.notice.reference")}</span>
          <input
            className={shared.input}
            maxLength={REFERENCE_MAX}
            value={reference}
            onChange={(e) => setReference(e.target.value)}
          />
        </label>
      </div>
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      {record.isError ? <Refusal error={record.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" variant="primary" disabled={record.isPending}>
          {record.isPending ? t("breaches.saving") : t("breaches.notice.recordSentSubmit")}
        </Button>
        <Button onClick={onClose}>{t("breaches.cancel")}</Button>
      </div>
    </form>
  );
}

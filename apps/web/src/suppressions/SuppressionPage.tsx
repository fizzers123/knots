import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { useState, type ReactNode } from "react";

import { activityQueryKey } from "../activity";
import { useT } from "../i18n";
import { routePaths } from "../shell/paths";
import { Dialog } from "../ticket/Dialog";
import { Button, Chip, PageHeader, Window } from "../ui";
import {
  end,
  flag,
  matchesQueryOptions,
  renew,
  review,
  suppressionKeys,
  suppressionQueryOptions,
  withdraw,
  type Suppression,
  type SuppressionDetail,
  type SuppressionMatch,
} from "./api";
import { CallError, StateChip, When, useMe, useWhen } from "./parts";
import { signalPath, suppressionsPath, signalsPath } from "./paths";
import {
  DEFAULT_DAYS,
  expiryAfter,
  MAX_DAYS,
  MAX_REASON,
  mayEnd,
  mayRenew,
  mayReview,
  mayWithdraw,
  oneLine,
  validDays,
  validText,
  type Me,
} from "./scope";
import styles from "./Suppressions.module.css";

const ID_RE = /^SUP-[1-9][0-9]{0,8}$/;

export function scopeText(
  t: (key: string, params?: Record<string, string | number>) => string,
  scope: Suppression["scope"],
): string {
  const detection = scope.detection;
  const key =
    detection.titlePrefix ?? detection.title ?? detection.category ?? detection.ruleId ?? "";
  const parts = [
    scope.sourceId,
    scope.kinds.map((k) => t(`suppressions.kind.${k}`)).join("/"),
    scope.severities.map((s) => t(`suppressions.severity.${s}`)).join("/"),
    key,
  ];
  const entities = scope.entities ?? [];
  if (entities.length > 0) parts.push(entities.join(", "));
  else if (scope.serviceId !== null && scope.serviceId !== undefined) parts.push(scope.serviceId);
  return parts.join(" · ");
}

/**
 * One suppression (FT-030, ADR 0025 S2, S4, S5): its record, revisions with their
 * decisions, the matches per day and the newest matches (each can be flagged as relevant),
 * and what the caller may do: withdraw, end, renew, and for a SOC lead other than the
 * creator the review of a suspended one (resume or end, always with a note). The API
 * decides every step again; a refusal is shown in plain words.
 */
export function SuppressionPage() {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const raw = params["suppressionId"];
  const id = typeof raw === "string" && ID_RE.test(raw) ? raw : "";
  const found = useQuery({ ...suppressionQueryOptions(id), enabled: id !== "" });
  const { me } = useMe();
  const detail = found.data;
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[
          { label: t("suppressions.breadcrumb") },
          { label: t("suppressions.list.title"), href: suppressionsPath },
          { label: id || t("suppressions.id"), mono: true },
        ]}
        chips={detail === undefined ? undefined : <StateChip state={detail.suppression.state} />}
        title={id === "" ? t("suppressions.id") : `${t("suppressions.id")} ${id}`}
      />
      {id === "" || found.isError ? (
        <p role="alert" className={styles.error}>
          {t("suppressions.page.notFound")}
        </p>
      ) : null}
      {found.isPending && id !== "" ? <p role="status">{t("suppressions.loading")}</p> : null}
      {detail === undefined ? null : <Body detail={detail} me={me} />}
    </div>
  );
}

/** The suppression's reason is plain text, rendered as text (S2). */
function Body({ detail, me }: { detail: SuppressionDetail; me: Me | undefined }) {
  const t = useT();
  const when = useWhen();
  const s = detail.suppression;
  return (
    <>
      <Window
        id="suppression.facts"
        title={t("suppressions.page.facts")}
        icon="summary"
        initiallyActive
      >
        <dl className={styles.facts} data-testid="suppression-facts">
          <dt>{t("suppressions.list.col.state")}</dt>
          <dd data-state={s.state}>
            <StateChip state={s.state} />{" "}
            {s.reviewReason === null || s.reviewReason === undefined
              ? null
              : t(`suppressions.reviewReason.${s.reviewReason}`)}
          </dd>
          <dt>{t("suppressions.page.ticket")}</dt>
          <dd>
            <Link to={routePaths.ticket} params={{ ticketId: s.ticketId }}>
              {s.ticketId}
            </Link>
          </dd>
          <dt>{t("suppressions.page.createdBy")}</dt>
          <dd>
            {s.createdBy}, <When iso={s.createdAt} />
          </dd>
          <dt>{t("suppressions.page.reason")}</dt>
          <dd>{s.reason}</dd>
          <dt>{t("suppressions.page.scope")}</dt>
          <dd className={styles.code}>{scopeText(t, s.scope)}</dd>
          <dt>{t("suppressions.page.width")}</dt>
          <dd>{t(`suppressions.width.${s.width}`)}</dd>
          <dt>{t("suppressions.page.outcome")}</dt>
          <dd>{t(`suppressions.outcome.${s.outcome}`)}</dd>
          <dt>{t("suppressions.page.startsAt")}</dt>
          <dd>
            {s.startsAt === null || s.startsAt === undefined ? "—" : <When iso={s.startsAt} />}
          </dd>
          <dt>{t("suppressions.page.expiresAt")}</dt>
          <dd>
            <When iso={s.expiresAt} />
          </dd>
          <dt>{t("suppressions.page.renewals")}</dt>
          <dd>{s.renewals ?? 0}</dd>
          <dt>{t("suppressions.page.guardrails")}</dt>
          <dd className={styles.code}>{s.guardrailsVersion}</dd>
          {s.reviewedAt === null || s.reviewedAt === undefined ? null : (
            <>
              <dt>{t("suppressions.page.review")}</dt>
              <dd>
                {t("suppressions.page.reviewBy", {
                  name: s.reviewedBy ?? "",
                  date: when(s.reviewedAt),
                  note: s.reviewNote ?? "",
                })}
              </dd>
            </>
          )}
          {s.endedAt === null || s.endedAt === undefined ? null : (
            <>
              <dt>{t("suppressions.state.ended")}</dt>
              <dd>
                {t("suppressions.page.ended", {
                  name: s.endedBy ?? "",
                  date: when(s.endedAt),
                  reason: s.endReason ?? "",
                })}
              </dd>
            </>
          )}
        </dl>
        {detail.pendingRevision === null || detail.pendingRevision === undefined ? null : (
          <p className={styles.notice}>
            {t("suppressions.page.pending", { revision: detail.pendingRevision })}
          </p>
        )}
        <Link to={signalsPath} search={{ suppressionId: s.id }}>
          {t("suppressions.signals.filter.bySuppression", { id: s.id })}
        </Link>
      </Window>
      <Actions detail={detail} me={me} />
      <Revisions detail={detail} />
      <Days detail={detail} />
      <Matches suppression={s} />
    </>
  );
}

function useRefresh(s: Suppression) {
  const queryClient = useQueryClient();
  return () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: suppressionKeys.all }),
      queryClient.invalidateQueries({ queryKey: ["approvals"] }),
      queryClient.invalidateQueries({ queryKey: activityQueryKey(s.ticketId) }),
    ]);
}

type Open = "none" | "withdraw" | "end" | "renew" | "review";

function Actions({ detail, me }: { detail: SuppressionDetail; me: Me | undefined }) {
  const t = useT();
  const s = detail.suppression;
  const refresh = useRefresh(s);
  const [open, setOpen] = useState<Open>("none");
  const [text, setText] = useState("");
  const [days, setDays] = useState(DEFAULT_DAYS);
  const [done, setDone] = useState<string | null>(null);
  const run = useMutation({
    mutationFn: async (what: "withdraw" | "end" | "renew" | "resume" | "endReview") => {
      if (what === "withdraw") return withdraw(s.id, oneLine(text));
      if (what === "end") return end(s.id, oneLine(text));
      if (what === "renew") return renew(s.id, expiryAfter(new Date(), days));
      return review(s.id, {
        decision: what === "resume" ? "resume" : "end",
        note: oneLine(text),
      });
    },
    onSuccess: async (_saved, what) => {
      const key = {
        withdraw: "suppressions.page.done.withdrawn",
        end: "suppressions.page.done.ended",
        renew: "suppressions.page.done.renewal",
        resume: "suppressions.page.done.resumed",
        endReview: "suppressions.page.done.ended",
      }[what];
      setDone(t(key));
      setOpen("none");
      setText("");
      await refresh();
    },
  });
  const choose = (next: Open) => {
    run.reset();
    setText("");
    setOpen(next);
  };
  const canWithdraw = mayWithdraw(me, s.createdBy, s.state, detail.pendingRevision);
  const canEnd = mayEnd(me, s.createdBy, s.state);
  const canRenew = mayRenew(me, s.state, detail.pendingRevision);
  const reviewable = s.state === "suspended";
  const canReview = reviewable && mayReview(me, s.createdBy);
  const textOk = validText(text);
  const noteField = (label: string, required: boolean): ReactNode => (
    <label className={styles.field}>
      {label}
      <textarea
        rows={2}
        maxLength={MAX_REASON}
        value={text}
        aria-required={required}
        onChange={(e) => setText(e.target.value)}
      />
    </label>
  );
  if (!(canWithdraw || canEnd || canRenew || reviewable)) {
    return done === null ? null : (
      <p role="status" className={styles.notice}>
        {done}
      </p>
    );
  }
  return (
    <Window id="suppression.actions" title={t("suppressions.page.actions")} icon="decide">
      <div className={styles.stack}>
        {done === null ? null : (
          <p role="status" className={styles.notice}>
            {done}
          </p>
        )}
        {reviewable ? (
          <section className={styles.stack} aria-label={t("suppressions.page.review.title")}>
            <h3 className={styles.subTitle}>{t("suppressions.page.review.title")}</h3>
            <p className={styles.muted}>{t("suppressions.page.review.intro")}</p>
            {canReview ? (
              open === "review" ? (
                <div className={styles.form}>
                  {noteField(t("suppressions.page.note"), true)}
                  <div className={styles.actions}>
                    <Button
                      variant="primary"
                      disabled={!textOk || run.isPending}
                      onClick={() => run.mutate("resume")}
                    >
                      {t("suppressions.page.review.resume")}
                    </Button>
                    <Button
                      disabled={!textOk || run.isPending}
                      onClick={() => run.mutate("endReview")}
                    >
                      {t("suppressions.page.review.end")}
                    </Button>
                    <Button onClick={() => choose("none")}>{t("suppressions.cancel")}</Button>
                  </div>
                </div>
              ) : (
                <div className={styles.actions}>
                  <Button onClick={() => choose("review")}>
                    {t("suppressions.page.review.title")}
                  </Button>
                </div>
              )
            ) : me !== undefined && me.id === s.createdBy ? (
              <p className={styles.muted}>{t("suppressions.page.review.notMine")}</p>
            ) : null}
          </section>
        ) : null}
        <div className={styles.actions}>
          {canWithdraw ? (
            <Button onClick={() => choose("withdraw")}>{t("suppressions.page.withdraw")}</Button>
          ) : null}
          {canEnd ? (
            <Button onClick={() => choose("end")}>{t("suppressions.page.end")}</Button>
          ) : null}
          {canRenew ? (
            <Button onClick={() => choose("renew")}>{t("suppressions.page.renew")}</Button>
          ) : null}
        </div>
        {run.isError ? <CallError error={run.error} /> : null}
      </div>
      {open === "withdraw" ? (
        <Dialog
          title={t("suppressions.page.withdraw.title")}
          description={t("suppressions.page.withdraw.description")}
          submitLabel={t("suppressions.page.withdraw")}
          pending={run.isPending}
          canSubmit={text.length <= MAX_REASON}
          onSubmit={() => run.mutate("withdraw")}
          onClose={() => choose("none")}
        >
          {noteField(t("suppressions.page.withdrawNote"), false)}
          {run.isError ? <CallError error={run.error} /> : null}
        </Dialog>
      ) : null}
      {open === "end" ? (
        <Dialog
          title={t("suppressions.page.end.title")}
          description={t("suppressions.page.end.description")}
          submitLabel={t("suppressions.page.end")}
          pending={run.isPending}
          canSubmit={textOk}
          onSubmit={() => run.mutate("end")}
          onClose={() => choose("none")}
        >
          {noteField(t("suppressions.page.endReason"), true)}
          {run.isError ? <CallError error={run.error} /> : null}
        </Dialog>
      ) : null}
      {open === "renew" ? (
        <Dialog
          title={t("suppressions.page.renew.title")}
          description={t("suppressions.page.renew.description")}
          submitLabel={t("suppressions.page.renew")}
          pending={run.isPending}
          canSubmit={validDays(days)}
          onSubmit={() => run.mutate("renew")}
          onClose={() => choose("none")}
        >
          <label className={styles.field}>
            {t("suppressions.page.renewDays")}
            <input
              type="number"
              min={1}
              max={MAX_DAYS}
              value={days}
              onChange={(e) => setDays(Number(e.target.value))}
            />
          </label>
          {run.isError ? <CallError error={run.error} /> : null}
        </Dialog>
      ) : null}
    </Window>
  );
}

function Revisions({ detail }: { detail: SuppressionDetail }) {
  const t = useT();
  const when = useWhen();
  return (
    <Window id="suppression.revisions" title={t("suppressions.page.revisions")} icon="history">
      <ol className={styles.list}>
        {detail.revisions.map((r) => {
          const decisions = (detail.approvals ?? []).filter((a) => a.revision === r.revision);
          return (
            <li key={r.revision} className={styles.item} data-revision={r.revision}>
              <p className={styles.subTitle}>
                {t("suppressions.page.revision", { revision: r.revision })}
              </p>
              <p>
                {t("suppressions.page.revisionFacts", {
                  date: when(r.expiresAt),
                  name: r.requestedBy,
                  steps: r.approvalSteps.map((step) => t(`suppressions.step.${step}`)).join(", "),
                })}
              </p>
              {r.preview === null || r.preview === undefined ? null : (
                <p className={styles.muted}>
                  {t("suppressions.page.revisionMatched", { count: r.preview.matched })}
                </p>
              )}
              {decisions.length === 0 ? (
                <p className={styles.muted}>{t("suppressions.page.noApprovals")}</p>
              ) : (
                <ul className={styles.list}>
                  {decisions.map((a) => (
                    <li key={`${a.step}-${a.approverId}`} data-decision={a.decision}>
                      {t("suppressions.page.approval", {
                        decision: t(`suppressions.decision.${a.decision}`),
                        name: a.approverId,
                        step: t(`suppressions.step.${a.step}`),
                        date: when(a.decidedAt),
                      })}
                      {a.note ? ` — ${a.note}` : ""}
                    </li>
                  ))}
                </ul>
              )}
            </li>
          );
        })}
      </ol>
    </Window>
  );
}

function Days({ detail }: { detail: SuppressionDetail }) {
  const t = useT();
  const days = detail.matchDays ?? [];
  return (
    <Window
      id="suppression.days"
      title={t("suppressions.page.days")}
      icon="chart"
      note={t("suppressions.page.matchCount", { count: detail.matchCount ?? 0 })}
    >
      {days.length === 0 ? (
        <p className={styles.muted}>{t("suppressions.page.daysNone")}</p>
      ) : (
        <div className={styles.scroll}>
          <table className={styles.table}>
            <thead>
              <tr>
                <th scope="col">{t("suppressions.preview.day")}</th>
                <th scope="col">{t("suppressions.matchOutcome.suppressed")}</th>
                <th scope="col">{t("suppressions.matchOutcome.downgraded")}</th>
                <th scope="col">{t("suppressions.matchOutcome.joined_open_case")}</th>
                <th scope="col">{t("suppressions.matchOutcome.canary_not_suppressed")}</th>
              </tr>
            </thead>
            <tbody>
              {days.map((d) => (
                <tr key={d.day}>
                  <td>{d.day}</td>
                  <td>{d.suppressed ?? 0}</td>
                  <td>{d.downgraded ?? 0}</td>
                  <td>{d.joinedOpenCase ?? 0}</td>
                  <td>{d.canaryNotSuppressed ?? 0}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Window>
  );
}

function Matches({ suppression }: { suppression: Suppression }) {
  const t = useT();
  const when = useWhen();
  const found = useQuery(matchesQueryOptions(suppression.id));
  const [flagging, setFlagging] = useState<SuppressionMatch | null>(null);
  const [note, setNote] = useState("");
  const [done, setDone] = useState(false);
  const refresh = useRefresh(suppression);
  const flagged = useMutation({
    mutationFn: (match: SuppressionMatch) => flag(suppression.id, match.id, oneLine(note)),
    onSuccess: async () => {
      setFlagging(null);
      setNote("");
      setDone(true);
      await refresh();
    },
  });
  const items = found.data?.items ?? [];
  const canFlag = suppression.state === "active";
  return (
    <Window id="suppression.matches" title={t("suppressions.page.matches")} icon="list">
      {done ? (
        <p role="status" className={styles.notice}>
          {t("suppressions.page.done.flagged")}
        </p>
      ) : null}
      {found.isPending ? <p role="status">{t("suppressions.loading")}</p> : null}
      {found.isError ? (
        <p role="alert" className={styles.error}>
          {t("suppressions.loadError")}
        </p>
      ) : null}
      {found.isSuccess && items.length === 0 ? (
        <p className={styles.muted}>{t("suppressions.page.matchesNone")}</p>
      ) : null}
      {items.length === 0 ? null : (
        <div className={styles.scroll}>
          <table className={styles.table}>
            <thead>
              <tr>
                <th scope="col">{t("suppressions.page.col.matched")}</th>
                <th scope="col">{t("suppressions.page.col.signal")}</th>
                <th scope="col">{t("suppressions.page.col.outcome")}</th>
                <th scope="col">{t("suppressions.page.col.entities")}</th>
                <th scope="col">
                  <span className="visually-hidden">{t("suppressions.page.flag")}</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {items.map((m) => (
                <tr key={m.id}>
                  <td>
                    <When iso={m.matchedAt} />
                  </td>
                  <td>
                    {m.signalId === null || m.signalId === undefined ? (
                      t(`suppressions.severity.${m.severity}`)
                    ) : (
                      <Link to={signalPath} params={{ signalId: m.signalId }}>
                        {t(`suppressions.kind.${m.kind}`)},{" "}
                        {t(`suppressions.severity.${m.severity}`)}
                      </Link>
                    )}
                  </td>
                  <td>
                    {t(`suppressions.matchOutcome.${m.outcome}`)}
                    {m.ticketId === null || m.ticketId === undefined ? null : (
                      <>
                        {" "}
                        <Link to={routePaths.ticket} params={{ ticketId: m.ticketId }}>
                          {m.ticketId}
                        </Link>
                      </>
                    )}
                  </td>
                  <td className={styles.code}>{(m.entityIds ?? []).join(", ")}</td>
                  <td>
                    {m.flagged === true ? (
                      <Chip tone="warning">{t("suppressions.page.flagged")}</Chip>
                    ) : canFlag ? (
                      <Button
                        size="small"
                        aria-label={t("suppressions.page.flagLabel", { time: when(m.matchedAt) })}
                        onClick={() => {
                          flagged.reset();
                          setFlagging(m);
                        }}
                      >
                        {t("suppressions.page.flag")}
                      </Button>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {flagging === null ? null : (
        <Dialog
          title={t("suppressions.page.flag.title")}
          description={t("suppressions.page.flag.description")}
          submitLabel={t("suppressions.page.flag.submit")}
          pending={flagged.isPending}
          canSubmit={validText(note)}
          onSubmit={() => flagged.mutate(flagging)}
          onClose={() => setFlagging(null)}
        >
          <label className={styles.field}>
            {t("suppressions.page.note")}
            <textarea
              rows={2}
              maxLength={MAX_REASON}
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          </label>
          {flagged.isError ? <CallError error={flagged.error} /> : null}
        </Dialog>
      )}
    </Window>
  );
}

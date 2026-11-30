import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useId, useMemo, useState } from "react";

import { meQueryOptions } from "../actions/queries";
import { Sheet } from "../actions/Sheet";
import { activityQueryKey } from "../activity";
import { useT } from "../i18n";
import { teamsQueryOptions } from "../queues/queries";
import { routePaths } from "../shell/paths";
import { Button } from "../ui";
import {
  create,
  createHome,
  preview,
  suppressionKeys,
  type Signal,
  type Suppression,
  type SuppressionPreview,
} from "./api";
import { CallError, RefusalList } from "./parts";
import { suppressionPath } from "./paths";
import {
  draftFromSignal,
  expiryAfter,
  HOME_TYPES,
  homeTeam,
  isEntityRef,
  isTicketRef,
  MAX_DAYS,
  MAX_REASON,
  oneLine,
  previewable,
  scopeOf,
  validText,
  type Draft,
} from "./scope";
import styles from "./Suppressions.module.css";

export interface SuppressHome {
  id: string;
  type: string;
}

export interface SuppressDialogProps {
  signal: Signal;
  /** The work item the dialog was opened from: offered as the home if it can be one. */
  from?: SuppressHome | undefined;
  onClose: () => void;
}

type HomeMode = "this" | "existing" | "new";

function previewKey(draft: Draft, homeId: string | undefined): string {
  return JSON.stringify({
    scope: scopeOf(draft),
    outcome: draft.outcome,
    days: draft.days,
    homeId,
  });
}

/**
 * "Suppress similar" (FT-030, ADR 0025 S2, S5, S9): the scope prefilled from the signal,
 * the creating work item (this one, an existing one, or a new problem ticket), the
 * outcome, the expiry and the reason; then the preview of the last 30 days with the
 * approval steps and every refusal in plain words. The request is offered only after a
 * preview of exactly the current inputs that the limits accept; nothing is hidden before a
 * second person approves (Q2).
 */
export function SuppressDialog({ signal, from, onClose }: SuppressDialogProps) {
  const t = useT();
  const id = useId();
  const queryClient = useQueryClient();
  const me = useQuery(meQueryOptions);
  const canBeHome = from !== undefined && HOME_TYPES.has(from.type);
  const [draft, setDraft] = useState<Draft>(() => draftFromSignal(signal));
  const [mode, setMode] = useState<HomeMode>(canBeHome ? "this" : "new");
  const [existing, setExisting] = useState("");
  const [newTitle, setNewTitle] = useState(() =>
    t("suppressions.dialog.home.newTitleDefault", { title: signal.title }).slice(0, 300),
  );
  const [added, setAdded] = useState("");
  const [seen, setSeen] = useState<{ key: string; result: SuppressionPreview } | null>(null);
  const [home, setHome] = useState<string | null>(null);
  const [created, setCreated] = useState<Suppression | null>(null);
  const teams = useQuery(teamsQueryOptions);
  const group = homeTeam(me.data?.user.groupIds, teams.data);

  const homeId = mode === "this" ? from?.id : mode === "existing" ? existing.trim() : undefined;
  const homeValid =
    mode === "this"
      ? canBeHome
      : mode === "existing"
        ? isTicketRef(existing.trim())
        : newTitle.trim() !== "" && group !== undefined;
  const key = previewKey(draft, homeId);
  const fresh = seen !== null && seen.key === key;

  const previewing = useMutation({
    mutationFn: () =>
      preview({
        ...(homeId === undefined || homeId === "" ? {} : { ticketId: homeId }),
        scope: scopeOf(draft),
        outcome: draft.outcome,
        expiresAt: expiryAfter(new Date(), draft.days),
      }),
    onSuccess: (result) => setSeen({ key, result }),
  });

  const requesting = useMutation({
    mutationFn: async () => {
      let ticketId = homeId;
      if (mode === "new") {
        ticketId = home ?? undefined;
        if (ticketId === undefined) {
          const ticket = await createHome({
            type: "problem",
            title: newTitle.trim().slice(0, 300),
            priority: "low",
            assignmentGroupId: group ?? "",
          });
          ticketId = ticket.id;
          setHome(ticket.id);
        }
      }
      if (ticketId === undefined || ticketId === "") throw new Error("no home");
      return create({
        ticketId,
        reason: oneLine(draft.reason),
        scope: scopeOf(draft),
        outcome: draft.outcome,
        expiresAt: expiryAfter(new Date(), draft.days),
      });
    },
    onSuccess: async (suppression) => {
      setCreated(suppression);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: suppressionKeys.all }),
        queryClient.invalidateQueries({ queryKey: activityQueryKey(suppression.ticketId) }),
      ]);
    },
  });

  const update = (patch: Partial<Draft>) => setDraft((d) => ({ ...d, ...patch }));
  const toggle = (entity: string, on: boolean) =>
    update({
      chosen: on ? [...draft.chosen, entity] : draft.chosen.filter((e) => e !== entity),
    });
  const addEntity = () => {
    const value = added.trim().toLowerCase();
    if (!isEntityRef(value) || draft.entities.includes(value)) return;
    update({ entities: [...draft.entities, value], chosen: [...draft.chosen, value] });
    setAdded("");
  };

  const refusals = fresh ? (seen.result.refusals ?? []) : [];
  const canRequest =
    fresh &&
    refusals.length === 0 &&
    validText(draft.reason) &&
    homeValid &&
    !requesting.isPending &&
    created === null;
  const titleId = `${id}-title`;

  return (
    <Sheet
      labelledBy={titleId}
      title={t("suppressions.dialog.title")}
      icon="alert"
      closable={!requesting.isPending}
      onClose={onClose}
    >
      <div className={styles.stack} data-testid="suppress-dialog">
        <h2 id={titleId} className={styles.subTitle}>
          {t("suppressions.dialog.title")}
        </h2>
        <p className={styles.muted}>{t("suppressions.dialog.intro")}</p>
        <p className={styles.muted}>
          {t("suppressions.dialog.from")}: <span className={styles.code}>{signal.title}</span>
        </p>
        {created !== null ? (
          <Created suppression={created} home={home} onClose={onClose} />
        ) : (
          <form
            className={styles.form}
            onSubmit={(event) => {
              event.preventDefault();
              if (canRequest) requesting.mutate();
            }}
          >
            <fieldset className={styles.fieldset}>
              <legend>{t("suppressions.dialog.home")}</legend>
              <p className={styles.muted}>{t("suppressions.dialog.home.hint")}</p>
              {canBeHome && from !== undefined ? (
                <label className={styles.choice}>
                  <input
                    type="radio"
                    name={`${id}-home`}
                    checked={mode === "this"}
                    onChange={() => setMode("this")}
                  />
                  {t("suppressions.dialog.home.this", { id: from.id })}
                </label>
              ) : null}
              <label className={styles.choice}>
                <input
                  type="radio"
                  name={`${id}-home`}
                  checked={mode === "existing"}
                  onChange={() => setMode("existing")}
                />
                {t("suppressions.dialog.home.existing")}
              </label>
              {mode === "existing" ? (
                <label className={styles.field}>
                  {t("suppressions.dialog.home.existingId")}
                  <input
                    value={existing}
                    maxLength={20}
                    onChange={(e) => setExisting(e.target.value.toUpperCase())}
                  />
                </label>
              ) : null}
              <label className={styles.choice}>
                <input
                  type="radio"
                  name={`${id}-home`}
                  checked={mode === "new"}
                  disabled={group === undefined}
                  onChange={() => setMode("new")}
                />
                {t("suppressions.dialog.home.new")}
              </label>
              {mode === "new" ? (
                <label className={styles.field}>
                  {t("suppressions.dialog.home.newTitle")}
                  <input
                    value={newTitle}
                    maxLength={300}
                    onChange={(e) => setNewTitle(e.target.value)}
                  />
                </label>
              ) : null}
            </fieldset>

            <fieldset className={styles.fieldset}>
              <legend>{t("suppressions.dialog.scope")}</legend>
              <dl className={styles.facts}>
                <dt>{t("suppressions.dialog.source")}</dt>
                <dd className={styles.code}>{draft.sourceId}</dd>
                <dt>{t("suppressions.dialog.kinds")}</dt>
                <dd>{draft.kinds.map((k) => t(`suppressions.kind.${k}`)).join(", ")}</dd>
                <dt>{t("suppressions.dialog.severities")}</dt>
                <dd>{draft.severities.map((s) => t(`suppressions.severity.${s}`)).join(", ")}</dd>
              </dl>
              <div className={styles.row}>
                <label className={styles.field}>
                  {t("suppressions.dialog.detection")}
                  <select
                    value={draft.mode}
                    onChange={(e) =>
                      update({ mode: e.target.value === "exact" ? "exact" : "prefix" })
                    }
                  >
                    <option value="prefix">{t("suppressions.dialog.match.prefix")}</option>
                    <option value="exact">{t("suppressions.dialog.match.exact")}</option>
                  </select>
                </label>
                <label className={styles.field}>
                  {t("suppressions.dialog.matchText")}
                  <input
                    value={draft.text}
                    maxLength={300}
                    onChange={(e) => update({ text: e.target.value })}
                  />
                </label>
              </div>
              <fieldset className={styles.fieldset}>
                <legend>{t("suppressions.dialog.entities")}</legend>
                <p className={styles.muted}>{t("suppressions.dialog.entities.hint")}</p>
                {draft.entities.map((entity) => (
                  <label key={entity} className={styles.choice}>
                    <input
                      type="checkbox"
                      checked={draft.chosen.includes(entity)}
                      onChange={(e) => toggle(entity, e.target.checked)}
                    />
                    <span className={styles.code}>{entity}</span>
                  </label>
                ))}
                <div className={styles.row}>
                  <label className={styles.field}>
                    {t("suppressions.dialog.addEntity")}
                    <input
                      value={added}
                      maxLength={260}
                      placeholder={t("suppressions.dialog.addEntityPlaceholder")}
                      onChange={(e) => setAdded(e.target.value)}
                    />
                  </label>
                  <Button type="button" onClick={addEntity} disabled={!isEntityRef(added.trim())}>
                    {t("suppressions.dialog.addEntityButton")}
                  </Button>
                </div>
              </fieldset>
            </fieldset>

            <div className={styles.row}>
              <label className={styles.field}>
                {t("suppressions.dialog.outcome")}
                <select
                  value={draft.outcome}
                  onChange={(e) =>
                    update({ outcome: e.target.value === "downgrade" ? "downgrade" : "suppress" })
                  }
                >
                  <option value="suppress">{t("suppressions.outcome.suppress")}</option>
                  <option value="downgrade">{t("suppressions.outcome.downgrade")}</option>
                </select>
              </label>
              <label className={styles.field}>
                {t("suppressions.dialog.days")}
                <input
                  type="number"
                  min={1}
                  max={MAX_DAYS}
                  value={draft.days}
                  onChange={(e) => update({ days: Number(e.target.value) })}
                />
              </label>
            </div>
            <div className={styles.field}>
              <label htmlFor={`${id}-reason`}>{t("suppressions.dialog.reason")}</label>
              <textarea
                id={`${id}-reason`}
                rows={2}
                maxLength={MAX_REASON}
                value={draft.reason}
                aria-describedby={`${id}-reason-hint`}
                onChange={(e) => update({ reason: e.target.value })}
              />
              <span id={`${id}-reason-hint`} className={styles.muted}>
                {t("suppressions.dialog.reason.hint")}
              </span>
            </div>

            <div className={styles.actions}>
              <Button
                type="button"
                disabled={!previewable(draft) || previewing.isPending}
                onClick={() => previewing.mutate()}
              >
                {previewing.isPending
                  ? t("suppressions.sending")
                  : seen === null
                    ? t("suppressions.dialog.preview")
                    : t("suppressions.dialog.previewAgain")}
              </Button>
            </div>
            {previewing.isError ? <CallError error={previewing.error} /> : null}
            {seen !== null && !fresh ? (
              <p className={styles.notice} role="status">
                {t("suppressions.dialog.previewStale")}
              </p>
            ) : null}
            {seen !== null ? <PreviewView result={seen.result} /> : null}

            {requesting.isError ? <CallError error={requesting.error} /> : null}
            {home !== null ? (
              <p className={styles.muted} role="status">
                {t("suppressions.dialog.ticketCreated", { id: home })}
              </p>
            ) : null}
            <div className={styles.actions}>
              <Button type="submit" variant="primary" disabled={!canRequest}>
                {requesting.isPending
                  ? t("suppressions.sending")
                  : t("suppressions.dialog.request")}
              </Button>
              <Button type="button" onClick={onClose} disabled={requesting.isPending}>
                {t("suppressions.cancel")}
              </Button>
            </div>
            {!fresh ? <p className={styles.muted}>{t("suppressions.dialog.requestHint")}</p> : null}
          </form>
        )}
      </div>
    </Sheet>
  );
}

function Created({
  suppression,
  home,
  onClose,
}: {
  suppression: Suppression;
  home: string | null;
  onClose: () => void;
}) {
  const t = useT();
  return (
    <div className={styles.stack} role="status" data-testid="suppression-created">
      <p>{t("suppressions.dialog.created", { id: suppression.id })}</p>
      {home !== null ? (
        <p>
          {t("suppressions.dialog.ticketCreated", { id: home })}{" "}
          <Link to={routePaths.ticket} params={{ ticketId: home }}>
            {home}
          </Link>
        </p>
      ) : null}
      <div className={styles.actions}>
        <Link to={suppressionPath} params={{ suppressionId: suppression.id }}>
          {t("suppressions.dialog.open", { id: suppression.id })}
        </Link>
        <Button onClick={onClose}>{t("suppressions.close")}</Button>
      </div>
    </div>
  );
}

/** The 30-day preview: counts, the upper-bound note, the steps and the refusals. */
export function PreviewView({ result }: { result: SuppressionPreview }) {
  const t = useT();
  const days = useMemo(() => [...(result.days ?? [])].reverse(), [result.days]);
  const unchecked = result.uncheckedKeys ?? [];
  const steps = result.approvalSteps ?? [];
  const refusals = result.refusals ?? [];
  return (
    <section
      className={`${styles.stack} ${styles.item}`}
      aria-label={t("suppressions.preview.title")}
      data-testid="suppression-preview"
    >
      <h3 className={styles.subTitle}>{t("suppressions.preview.title")}</h3>
      <p data-testid="suppression-preview-matched">
        {t(
          result.matched === 1
            ? "suppressions.preview.matched.one"
            : "suppressions.preview.matched.other",
          { count: result.matched },
        )}{" "}
        · {t("suppressions.preview.maxPerDay", { count: result.maxPerDay })}
      </p>
      {result.truncated === true ? (
        <p className={styles.notice}>
          {t("suppressions.preview.truncated", { rows: result.rowsScanned })}
        </p>
      ) : null}
      {unchecked.length > 0 ? (
        <p className={styles.notice} data-testid="suppression-preview-unchecked">
          {t("suppressions.preview.unchecked", {
            keys: unchecked.map((k) => t(`suppressions.preview.uncheckedKey.${k}`)).join(", "),
          })}
        </p>
      ) : null}
      {(result.canariesSkipped ?? 0) > 0 ? (
        <p className={styles.muted}>
          {t("suppressions.preview.canaries", { count: result.canariesSkipped ?? 0 })}
        </p>
      ) : null}
      {days.length > 0 ? (
        <div className={styles.scroll}>
          <table className={styles.table}>
            <caption className={styles.muted}>{t("suppressions.preview.days")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("suppressions.preview.day")}</th>
                <th scope="col">{t("suppressions.preview.count")}</th>
                <th scope="col">{t("suppressions.preview.dispositions")}</th>
              </tr>
            </thead>
            <tbody>
              {days.map((day) => (
                <tr key={day.day}>
                  <td>{day.day}</td>
                  <td>{day.matched}</td>
                  <td>
                    {(day.byDisposition ?? [])
                      .map(
                        (c) =>
                          `${t(`suppressions.disposition.${c.disposition}`)} ${String(c.count)}`,
                      )
                      .join(", ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      <h4 className={styles.subTitle}>{t("suppressions.preview.steps")}</h4>
      {steps.length === 0 ? (
        <p className={styles.muted}>{t("suppressions.preview.stepsNone")}</p>
      ) : (
        <ol aria-label={t("suppressions.preview.steps")} data-testid="suppression-preview-steps">
          {steps.map((step) => (
            <li key={step}>{t(`suppressions.step.${step}`)}</li>
          ))}
        </ol>
      )}
      {refusals.length === 0 ? (
        <p>{t("suppressions.preview.fits")}</p>
      ) : (
        <>
          <h4 className={styles.subTitle}>{t("suppressions.preview.refusals")}</h4>
          <RefusalList codes={refusals} label={t("suppressions.preview.refusals")} />
        </>
      )}
    </section>
  );
}

import { useInfiniteQuery, useQueries, useQuery } from "@tanstack/react-query";
import { useEffect, useId, useRef, useState, type FormEvent } from "react";

import { approvalsPath } from "../actions";
import { activityQueryOptions } from "../activity";
import { EntityLink } from "../entities";
import { mayWork } from "../findings/sharedApi";
import findingStyles from "../findings/shared.module.css";
import { Heading, useNow } from "../findings/shared";
import { useLocale, useT, type Translate } from "../i18n";
import { ApiError } from "../shell/api";
import { bevelRaised } from "../styles/classes";
import { meQueryOptions } from "../ticket/queries";
import { isMasked } from "../ticket/masked";
import type { TicketSlotProps } from "../ticket/slots";
import { Button, Chip, InAppLink, type ChipTone } from "../ui";
import {
  ctiEntityQueryOptions,
  sightingRunsQueryOptions,
  usePreviewSighting,
  useRequestSighting,
  type SightingPreview,
} from "./api";
import styles from "./Cti.module.css";
import {
  apiRefusalOf,
  candidateIds,
  ctiOfAttributes,
  idsInData,
  justificationProblem,
  NEVER_LEAVES,
  pastValidity,
  quotedIds,
  sightable,
  sightingsOf,
  type CtiIndicator,
  type Sighting,
  type SightingState,
} from "./model";
import { formatTime, IndicatorFacts, Time, TlpChip } from "./parts";

const RUN_TONE: Readonly<Record<SightingState, ChipTone>> = {
  waiting_for_approval: "info",
  sending: "info",
  published: "success",
  not_confirmed: "warning",
  failed: "danger",
  rejected: "neutral",
  cancelled: "neutral",
};
const POLL_MS = 5000;

/** The text of a failed preview or request: a known reason, never the server's message. */
export function sightingErrorText(error: unknown, t: Translate): string {
  if (!(error instanceof ApiError)) return t("cti.refusal.other");
  if (error.status === 429) return t("cti.refusal.rate_limited");
  if (error.status === 403) return t("cti.refusal.forbidden");
  const reason = apiRefusalOf(error.reason) ?? apiRefusalOf(error.code);
  if (reason !== undefined) return t(`cti.refusal.${reason}`);
  if (error.status === 503) return t("cti.refusal.cti_unavailable");
  return t("cti.refusal.other");
}

interface Row {
  entityId: string;
  indicator: CtiIndicator;
}

/** A masked text is no source of ids (its maskedFields, AN-083): never the marker. */
function useIndicatorRows({ ticket, sections }: TicketSlotProps): Row[] {
  const activity = useInfiniteQuery(activityQueryOptions(ticket.id, "all"));
  const refs = (activity.data?.pages ?? []).flatMap((page) =>
    page.items.flatMap((entry) => (entry.entityRef == null ? [] : [entry.entityRef])),
  );
  const candidates = candidateIds([
    quotedIds(
      isMasked(ticket, "title") ? "" : ticket.title,
      isMasked(ticket, "descriptionMd") ? "" : (ticket.descriptionMd ?? ""),
    ),
    refs,
    ...(sections ?? []).map((section) => idsInData(section.data)),
  ]);
  const entities = useQueries({
    queries: candidates.map((id) => ctiEntityQueryOptions(id)),
  });
  const rows: Row[] = [];
  entities.forEach((query, index) => {
    const entityId = candidates[index];
    if (entityId === undefined || query.data === undefined) return;
    for (const source of ctiOfAttributes(query.data.attributes ?? {})) {
      for (const indicator of source.indicators) rows.push({ entityId, indicator });
    }
  });
  return rows;
}

/**
 * "Report sighting" on an incident (AN-036, ADR 0030 CT6; the routes of AN-034): the CTI
 * indicators the incident's entities carry, the preview of the exact JSON that would leave
 * (rendered as text, never as HTML), the request with a justification and a confirmation,
 * and every sighting of the incident with its approval state and its result (`published`
 * only after a read-back, otherwise `not confirmed`).
 *
 * A CTI outage degrades only this panel (NFR-12): every call here is its own query or
 * mutation, and the slot boundary of the ticket page catches a render error.
 *
 * Nothing shows until an entity carries an indicator or a sighting exists: the panel stays
 * out of every other incident (and out of the way while it looks).
 */
export function SightingPanel(props: TicketSlotProps) {
  const { ticket } = props;
  const t = useT();
  const titleId = useId();
  const now = useNow();
  const me = useQuery(meQueryOptions);
  const works = mayWork(me.data?.user, ticket);
  const rows = useIndicatorRows(props);
  const runs = useQuery({
    ...sightingRunsQueryOptions(ticket.id),
    refetchInterval: (query) =>
      sightingsOf(query.state.data ?? []).some(
        (s) => s.state === "waiting_for_approval" || s.state === "sending",
      )
        ? POLL_MS
        : false,
  });
  const sightings = sightingsOf(runs.data ?? []);
  const [selected, setSelected] = useState<Row | null>(null);
  const [done, setDone] = useState(false);

  if (rows.length === 0 && sightings.length === 0) return null;

  return (
    <section className={`${findingStyles.workPanel} ${bevelRaised}`} aria-labelledby={titleId}>
      <Heading level={2} id={titleId}>
        {t("cti.sightings.title")}
      </Heading>
      <p className={styles.muted}>{t("cti.sightings.intro")}</p>
      {done ? (
        <p role="status" className={styles.success}>
          {t("cti.preview.requested")}
        </p>
      ) : null}
      {rows.length > 0 ? (
        <>
          <Heading level={3}>{t("cti.sightings.indicators")}</Heading>
          {!works ? <p className={styles.muted}>{t("cti.sightings.readOnly")}</p> : null}
          <ul className={styles.list} aria-label={t("cti.sightings.indicators")}>
            {rows.map((row) => (
              <li key={`${row.entityId}|${row.indicator.stixId}`} className={styles.item}>
                <div className={styles.itemHead}>
                  <EntityLink entityId={row.entityId} />
                  <TlpChip tlp={row.indicator.tlp} />
                </div>
                <IndicatorFacts indicator={row.indicator} now={now} />
                <SightableLine
                  row={row}
                  now={now}
                  works={works}
                  busy={selected !== null}
                  onReport={() => {
                    setDone(false);
                    setSelected(row);
                  }}
                />
                {selected?.indicator.stixId === row.indicator.stixId &&
                selected.entityId === row.entityId ? (
                  <Preview
                    ticketId={ticket.id}
                    row={row}
                    onClose={(requested) => {
                      setSelected(null);
                      setDone(requested);
                    }}
                  />
                ) : null}
              </li>
            ))}
          </ul>
        </>
      ) : null}
      <Sightings sightings={sightings} failed={runs.isError} onRetry={() => void runs.refetch()} />
    </section>
  );
}

function SightableLine({
  row,
  now,
  works,
  busy,
  onReport,
}: {
  row: Row;
  now: number;
  works: boolean;
  busy: boolean;
  onReport: () => void;
}) {
  const t = useT();
  const { indicator } = row;
  if (indicator.tlp !== undefined && NEVER_LEAVES.has(indicator.tlp)) {
    return (
      <p className={styles.muted}>
        {t("cti.sightings.notSightable.never_leaves", { tlp: t(`cti.tlp.${indicator.tlp}`) })}
      </p>
    );
  }
  if (!indicator.active || pastValidity(indicator, now)) {
    return <p className={styles.muted}>{t("cti.sightings.notSightable.inactive")}</p>;
  }
  if (!works || !sightable(indicator, now)) return null;
  return (
    <div className={styles.actions}>
      <Button
        disabled={busy}
        onClick={onReport}
        aria-label={t("cti.sightings.reportOf", { stixId: indicator.stixId })}
      >
        {t("cti.sightings.report")}
      </Button>
    </div>
  );
}

/**
 * Asks for one preview per opening, also under StrictMode's double effect. A refused request
 * stays open and is shown from `request.error`.
 */
function Preview({
  ticketId,
  row,
  onClose,
}: {
  ticketId: string;
  row: Row;
  onClose: (requested: boolean) => void;
}) {
  const t = useT();
  const titleId = useId();
  const jsonId = useId();
  const justificationId = useId();
  const hintId = useId();
  const preview = usePreviewSighting(ticketId);
  const request = useRequestSighting(ticketId);
  const previewAsked = useRef(false);
  const [justification, setJustification] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const body = { instanceId: row.indicator.instanceId, indicatorId: row.indicator.stixId };

  const { mutate } = preview;
  const { instanceId, stixId } = row.indicator;
  useEffect(() => {
    if (previewAsked.current) return;
    previewAsked.current = true;
    mutate({ instanceId, indicatorId: stixId });
  }, [mutate, instanceId, stixId]);

  const trimmed = justification.trim();
  const problem = justificationProblem(trimmed);
  const result: SightingPreview | undefined = preview.data;

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (result === undefined || problem !== undefined || !confirmed) return;
    const requested = await request
      .mutateAsync({
        ...body,
        envelopeSha256: result.envelopeSha256,
        justification: trimmed,
        confirm: true,
      })
      .then(
        () => true,
        () => false,
      );
    if (requested) onClose(true);
  };

  return (
    <div className={styles.view} role="group" aria-labelledby={titleId}>
      <Heading level={4} id={titleId}>
        {t("cti.preview.title")}
      </Heading>
      {preview.isPending ? (
        <p role="status" className={styles.muted}>
          {t("cti.preview.loading")}
        </p>
      ) : null}
      {preview.isError ? (
        <div role="alert" className={styles.error}>
          <p>{sightingErrorText(preview.error, t)}</p>
        </div>
      ) : null}
      {result !== undefined ? (
        <form className={styles.form} onSubmit={(event) => void submit(event)}>
          <p className={styles.muted}>{t("cti.preview.intro")}</p>
          <dl className={styles.facts}>
            <dt>{t("cti.preview.collection")}</dt>
            <dd className={styles.id}>{result.collectionId}</dd>
            <dt>{t("cti.preview.tlp")}</dt>
            <dd>
              <TlpChip tlp={result.tlp} />
            </dd>
            <dt>{t("cti.preview.count")}</dt>
            <dd>{result.count}</dd>
            {result.firstSeen != null && result.lastSeen != null ? (
              <>
                <dt>{t("cti.preview.seen")}</dt>
                <dd>
                  <Time iso={result.firstSeen} /> – <Time iso={result.lastSeen} />
                </dd>
              </>
            ) : null}
            <dt>{t("cti.preview.sha")}</dt>
            <dd className={styles.id}>{result.envelopeSha256}</dd>
          </dl>
          <p id={jsonId} className={styles.label}>
            {t("cti.preview.json")}
          </p>
          <pre className={styles.json} aria-labelledby={jsonId} tabIndex={0}>
            {JSON.stringify(result.envelope, null, 2)}
          </pre>
          <label htmlFor={justificationId} className={styles.label}>
            {t("cti.preview.justification")}
          </label>
          <input
            id={justificationId}
            className={styles.input}
            value={justification}
            maxLength={600}
            aria-describedby={hintId}
            aria-invalid={trimmed !== "" && problem !== undefined}
            onChange={(event) => setJustification(event.target.value)}
          />
          <p id={hintId} className={styles.muted}>
            {trimmed !== "" && problem !== undefined
              ? t(`cti.preview.justification.${problem}`)
              : t("cti.preview.justificationHint")}
          </p>
          <label className={styles.choice}>
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(event) => setConfirmed(event.target.checked)}
            />
            <span>{t("cti.preview.confirm")}</span>
          </label>
          {request.isError ? (
            <p role="alert" className={styles.error}>
              {sightingErrorText(request.error, t)}
            </p>
          ) : null}
          <div className={styles.actions}>
            <Button
              type="submit"
              variant="primary"
              disabled={problem !== undefined || !confirmed || request.isPending}
            >
              {request.isPending ? t("cti.preview.requesting") : t("cti.preview.request")}
            </Button>
            <Button type="button" onClick={() => onClose(false)}>
              {t("cti.preview.cancel")}
            </Button>
          </div>
        </form>
      ) : null}
      {result === undefined && !preview.isPending ? (
        <div className={styles.actions}>
          <Button type="button" onClick={() => onClose(false)}>
            {t("cti.preview.cancel")}
          </Button>
        </div>
      ) : null}
    </div>
  );
}

function runHint(sighting: Sighting, t: Translate): string | undefined {
  switch (sighting.state) {
    case "waiting_for_approval":
      return t("cti.run.waitingHint");
    case "published":
      return t("cti.run.publishedHint");
    case "not_confirmed":
      return t("cti.run.notConfirmedHint");
    case "failed":
      return sighting.refusal === undefined
        ? t("cti.run.failedHint")
        : t(`cti.refusal.${sighting.refusal}`);
    default:
      return undefined;
  }
}

function Sightings({
  sightings,
  failed,
  onRetry,
}: {
  sightings: readonly Sighting[];
  failed: boolean;
  onRetry: () => void;
}) {
  const t = useT();
  const locale = useLocale();
  return (
    <>
      <Heading level={3}>{t("cti.sightings.runs")}</Heading>
      {failed ? (
        <div role="alert" className={styles.error}>
          <p>{t("cti.sightings.runsError")}</p>
          <Button size="small" onClick={onRetry}>
            {t("common.retry")}
          </Button>
        </div>
      ) : sightings.length === 0 ? (
        <p className={styles.muted}>{t("cti.sightings.noRuns")}</p>
      ) : (
        <ul className={styles.list} aria-label={t("cti.sightings.runs")}>
          {sightings.map((sighting) => {
            const hint = runHint(sighting, t);
            return (
              <li key={sighting.runId} className={styles.item} data-state={sighting.state}>
                <div className={styles.itemHead}>
                  <Chip tone={RUN_TONE[sighting.state]}>{t(`cti.run.${sighting.state}`)}</Chip>
                  {sighting.indicatorId !== undefined ? (
                    <span className={styles.id}>
                      {t("cti.sightings.of", { stixId: sighting.indicatorId })}
                    </span>
                  ) : null}
                </div>
                {hint !== undefined ? <p className={styles.muted}>{hint}</p> : null}
                <p className={styles.muted}>
                  {t("cti.sightings.requestedBy", { userId: sighting.requestedBy })}
                  {sighting.approvedBy !== undefined
                    ? ` · ${t("cti.sightings.approvedBy", { userId: sighting.approvedBy })}`
                    : ""}
                </p>
                {sighting.outcome?.checkedAt !== undefined ? (
                  <p className={styles.muted}>
                    {t("cti.sightings.checkedAt", {
                      time: formatTime(sighting.outcome.checkedAt, locale),
                    })}
                  </p>
                ) : null}
                {sighting.state === "waiting_for_approval" ? (
                  <InAppLink href={approvalsPath}>{t("cti.sightings.openApprovals")}</InAppLink>
                ) : null}
              </li>
            );
          })}
        </ul>
      )}
    </>
  );
}

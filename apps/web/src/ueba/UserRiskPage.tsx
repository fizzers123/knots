import { useQuery } from "@tanstack/react-query";
import { useNavigate, useParams } from "@tanstack/react-router";
import type { Priority } from "@vibesoar/contracts-ts";
import { useId, useState, type FormEvent } from "react";

import { EntityLink, WorkItemLink } from "../entities";
import { DateTime } from "../findings/shared";
import { errorCode, errorStatus, USER_ID_RE } from "../findings/sharedApi";
import { useT } from "../i18n";
import { routePaths } from "../shell/paths";
import { bevelSunken } from "../styles/classes";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import { Button, Classification, Chip, PageHeader, Severity, Window } from "../ui";
import {
  useOpenCase,
  userRiskQueryOptions,
  type RiskEntity,
  type RiskFactor,
  type RiskPoint,
  type RiskScore,
  type RiskTicket,
  type UserRisk,
} from "./api";
import styles from "./Risk.module.css";

const FACTORS = new Set([
  "off_hours_activity",
  "bulk_downloads",
  "unusual_sign_in_location",
  "hr_signals",
  "malware_on_own_device",
]);
const EVIDENCE_KEYS = new Set([
  "offHoursDays",
  "peerMedian",
  "bulkDays",
  "threshold",
  "places",
  "unusualPlaces",
  "noticePeriod",
  "roleChange",
  "alerts",
  "riskScore",
  "rules",
  "techniques",
]);
/** Products with a display name in the catalog (`ueba.product.*`); others show their id. */
const PRODUCTS = new Set(["exabeam"]);
const EDGES = new Set([
  "owns",
  "member_of",
  "runs_on",
  "allowed_by",
  "created_by_request",
  "communicates_with",
  "executed",
  "received",
  "located_in",
  "has_vulnerability",
  "grants_access_to",
  "resolves_to",
  "logged_on_to",
  "instance_of",
  "owned_by",
]);
const PRIORITIES: readonly Priority[] = ["low", "medium", "high", "critical"];
const REASON_MAX = 2000;

type T = ReturnType<typeof useT>;

function productName(t: T, connector: string): string {
  return PRODUCTS.has(connector) ? t(`ueba.product.${connector}`) : connector;
}

function isAlertRisk(score: RiskScore): boolean {
  return score.mode === "alert_risk";
}

function sourceName(t: T, score: RiskScore): string {
  if (score.provider === "builtin") {
    return t("ueba.risk.source.builtin", { simpleName: t("capability.simple.ueba") });
  }
  if (isAlertRisk(score)) {
    return t("ueba.risk.source.alertRisk", { product: productName(t, score.provider) });
  }
  return t("ueba.risk.source.product", { connector: score.provider });
}

function scoredBy(t: T, by: RiskScore["scoredBy"], alertRisk = false): string {
  if (by.kind === "flow") {
    return t("ueba.risk.by.flow", { flowId: by.flowId ?? "", version: by.version ?? 0 });
  }
  if (by.kind === "product" && alertRisk) {
    return t("ueba.risk.by.alertRisk", { product: productName(t, by.connectorId ?? "") });
  }
  if (by.kind === "product") return t("ueba.risk.by.product", { connector: by.connectorId ?? "" });
  return t("ueba.risk.by.default");
}

function factorName(t: T, factor: RiskFactor): string {
  return FACTORS.has(factor.id) ? t(`ueba.factor.${factor.id}`) : factor.label;
}

/** Errors carry a vetted code only (never response text, NFR-07). */
export function caseErrorKey(error: unknown): string {
  const status = errorStatus(error);
  const code = errorCode(error);
  if (status === 403) return "ueba.case.error.forbidden";
  if (status === 429) return "ueba.case.error.rateLimited";
  if (status === 422) return "ueba.case.error.invalid";
  if (status === 409 || code === "conflict") return "ueba.case.error.conflict";
  return "ueba.case.error.failed";
}

/**
 * The risk page of a user (FT-020, /ueba/users/$userId): each source's score with its
 * history, the factors with their weights and the evidence behind each, the linked work
 * items and entities, and "Report a possible account compromise" (an incident for SOC L2,
 * never an insider risk case: ADR 0029 IR9). A score always names its source (KNOTS Simple
 * UEBA, or a product with FT-021); two sources are shown side by side, never blended. A
 * product that scores alerts, not users (Exabeam, FT-022), is marked as its alert risk.
 * Restricted factors (HR need-to-know) arrive masked from the API for a reader without the
 * topic: the page says that one exists and shows nothing of its value (NFR-07).
 */
export function UserRiskPage() {
  const t = useT();
  const { userId = "" } = useParams({ strict: false });
  const valid = USER_ID_RE.test(userId);
  const risk = useQuery({ ...userRiskQueryOptions(userId), enabled: valid });
  const [opening, setOpening] = useState(false);

  const title = risk.data?.displayName ?? userId;
  const canOpen = (risk.data?.scores ?? []).length > 0;
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[{ label: t("capability.ueba") }, { label: title }]}
        title={title}
        description={t("ueba.risk.intro")}
        actions={
          canOpen && !opening ? (
            <Button variant="primary" onClick={() => setOpening(true)}>
              {t("ueba.case.open")}
            </Button>
          ) : undefined
        }
      />
      {!valid || (risk.isError && errorStatus(risk.error) === 404) ? (
        <p role="alert" className={styles.notice}>
          {t("ueba.risk.notFound")}
        </p>
      ) : risk.isError ? (
        <div role="alert" className={styles.notice}>
          <p>{t("ueba.risk.failed")}</p>
          <Button onClick={() => void risk.refetch()}>{t("common.retry")}</Button>
        </div>
      ) : risk.data === undefined ? (
        <p className={styles.notice}>{t("ueba.risk.loading")}</p>
      ) : (
        <RiskBody risk={risk.data} opening={opening} onCloseCase={() => setOpening(false)} />
      )}
    </div>
  );
}

function RiskBody({
  risk,
  opening,
  onCloseCase,
}: {
  risk: UserRisk;
  opening: boolean;
  onCloseCase: () => void;
}) {
  const t = useT();
  const scores = risk.scores ?? [];
  const first = scores[0];
  return (
    <>
      {opening && first !== undefined ? (
        <OpenCase userId={risk.userId} band={first.band} onClose={onCloseCase} />
      ) : null}
      {scores.length === 0 ? (
        <p className={styles.notice}>{t("ueba.risk.noScore")}</p>
      ) : (
        <div className={styles.sources}>
          {scores.map((score) => (
            <SourceScore key={score.provider} score={score} />
          ))}
        </div>
      )}
      <div className={styles.links}>
        <LinkedTickets tickets={risk.tickets ?? []} />
        <LinkedEntities entities={risk.entities ?? []} />
      </div>
    </>
  );
}

function SourceScore({ score }: { score: RiskScore }) {
  const t = useT();
  const name = sourceName(t, score);
  const restricted = score.restricted ?? null;
  const alertRisk = isAlertRisk(score);
  return (
    <section className={styles.source} data-provider={score.provider} data-mode={score.mode}>
      <Window
        id={`ueba.risk.score-${score.mode}`}
        title={t("ueba.risk.scoreTitle", { source: name })}
        icon="chart"
        initiallyActive
      >
        <dl className={styles.facts}>
          <dt>{t(alertRisk ? "ueba.risk.alertRiskLabel" : "ueba.view.scoreLabel")}</dt>
          <dd className={styles.score}>
            {t("ueba.view.score", { score: score.score, max: score.maxScore })}
          </dd>
          <dt>{t("ueba.view.bandLabel")}</dt>
          <dd>
            <Severity level={score.band} label={t(`ueba.band.${score.band}`)} />
          </dd>
          {score.verdict != null ? (
            <>
              <dt>{t("ueba.view.verdictLabel")}</dt>
              <dd>{t(`ueba.verdict.${score.verdict}`)}</dd>
            </>
          ) : null}
          {score.peerGroup != null ? (
            <>
              <dt>{t("ueba.view.peerGroupLabel")}</dt>
              <dd>{score.peerGroup.label}</dd>
            </>
          ) : null}
          <dt>{t("ueba.risk.windowLabel")}</dt>
          <dd>{t("ueba.risk.window", { days: score.windowDays })}</dd>
          <dt>{t("ueba.risk.scoredByLabel")}</dt>
          <dd>{scoredBy(t, score.scoredBy, alertRisk)}</dd>
          <dt>{t("ueba.risk.computedLabel")}</dt>
          <dd>
            <DateTime iso={score.computedAt} />
          </dd>
        </dl>
        {alertRisk ? (
          <p className={styles.muted} data-alert-risk="note">
            {t("ueba.risk.alertRiskNote", { product: productName(t, score.provider) })}
          </p>
        ) : null}
        {!score.complete ? <p className={styles.muted}>{t("ueba.view.incomplete")}</p> : null}
        {restricted !== null && restricted.masked ? (
          <p className={styles.restricted} data-restricted="masked">
            {t("ueba.risk.restrictedMasked", {
              count: (restricted.factorIds ?? []).length,
              topic: restricted.needToKnow,
            })}
          </p>
        ) : null}
        {restricted !== null &&
        !restricted.masked &&
        restricted.scoreWithRestricted != null &&
        restricted.bandWithRestricted != null ? (
          <p className={styles.restricted} data-restricted="shown">
            {t("ueba.risk.restrictedShown", {
              topic: restricted.needToKnow,
              score: restricted.scoreWithRestricted,
              max: score.maxScore,
              band: t(`ueba.band.${restricted.bandWithRestricted}`),
            })}
          </p>
        ) : null}
      </Window>
      {alertRisk ? null : <History score={score} />}
      <Factors score={score} />
    </section>
  );
}

function History({ score }: { score: RiskScore }) {
  const t = useT();
  const points = score.history ?? [];
  const withRestricted = points.some((p) => p.scoreWithRestricted != null);
  return (
    <Window
      id={`ueba.risk.history-${score.mode}`}
      title={t("ueba.risk.historyTitle")}
      icon="history"
      note={t("ueba.risk.historyNote")}
    >
      {points.length === 0 ? (
        <p className={styles.muted}>{t("ueba.risk.history.empty")}</p>
      ) : (
        <table className={styles.table}>
          <thead>
            <tr>
              <th scope="col">{t("ueba.risk.history.at")}</th>
              <th scope="col">{t("ueba.risk.history.score")}</th>
              {withRestricted ? <th scope="col">{t("ueba.risk.history.withRestricted")}</th> : null}
              <th scope="col">{t("ueba.risk.history.by")}</th>
            </tr>
          </thead>
          <tbody>
            {points.map((point) => (
              <tr key={point.at}>
                <td>
                  <DateTime iso={point.at} />
                </td>
                <td className={styles.score}>
                  <meter
                    className={styles.bar}
                    min={0}
                    max={score.maxScore}
                    value={point.score}
                    aria-hidden="true"
                  />
                  {t("ueba.view.score", { score: point.score, max: score.maxScore })}
                </td>
                {withRestricted ? (
                  <td className={styles.score}>
                    {point.scoreWithRestricted != null
                      ? t("ueba.view.score", {
                          score: point.scoreWithRestricted,
                          max: score.maxScore,
                        })
                      : null}
                  </td>
                ) : null}
                <td>{scoredBy(t, point.scoredBy)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Window>
  );
}

function Factors({ score }: { score: RiskScore }) {
  const t = useT();
  const alertRisk = isAlertRisk(score);
  return (
    <Window
      id={`ueba.risk.factors-${score.mode}`}
      title={t(alertRisk ? "ueba.risk.alertsTitle" : "ueba.risk.factorsTitle")}
      icon="list"
      note={
        alertRisk
          ? t("ueba.risk.alertsNote", { product: productName(t, score.provider) })
          : t("ueba.risk.factorsNote")
      }
    >
      <ul className={styles.factorList} aria-label={t("ueba.view.factorsLabel")}>
        {score.factors.map((factor) => (
          <FactorItem key={factor.id} factor={factor} history={score.history ?? []} />
        ))}
      </ul>
    </Window>
  );
}

function FactorItem({ factor, history }: { factor: RiskFactor; history: readonly RiskPoint[] }) {
  const t = useT();
  const name = factorName(t, factor);
  const masked = factor.status === "restricted";
  const trend = masked
    ? []
    : history
        .map((p) => p.factorPoints?.[factor.id])
        .filter((p): p is number => typeof p === "number");
  const evidence = Object.entries(factor.evidence ?? {}).filter(
    (entry): entry is [string, number] => typeof entry[1] === "number",
  );
  let value: string;
  if (masked) value = t("ueba.view.restricted");
  else if (factor.status === "unavailable") value = t("ueba.view.unavailable");
  else value = t("ueba.view.points", { points: factor.points ?? 0, max: factor.maxPoints });
  return (
    <li className={styles.factor} data-status={factor.status} data-factor={factor.id}>
      <div className={styles.factorHead}>
        <span className={styles.factorName}>{name}</span>
        <Chip tone="neutral">{t(`ueba.evidence.${factor.evidenceKind}`)}</Chip>
        <span className={styles.points}>{value}</span>
      </div>
      {masked ? (
        <p className={styles.muted}>
          {t("ueba.risk.factor.restricted", { topic: factor.needToKnow ?? "" })}
        </p>
      ) : (
        <>
          {factor.observed != null && factor.observed !== "" ? <p>{factor.observed}</p> : null}
          {evidence.length > 0 ? (
            <dl
              className={styles.evidence}
              aria-label={t("ueba.risk.factor.evidenceLabel", { factor: name })}
            >
              {evidence.map(([key, count]) => (
                <div key={key}>
                  <dt>{EVIDENCE_KEYS.has(key) ? t(`ueba.evidenceKey.${key}`) : key}</dt>
                  <dd className={styles.score}>{count}</dd>
                </div>
              ))}
            </dl>
          ) : null}
          {trend.length > 1 ? (
            <p className={styles.muted}>
              {t("ueba.risk.factor.trend", { points: trend.join(" → ") })}
            </p>
          ) : null}
        </>
      )}
    </li>
  );
}

/** A masked title is decided from the item's maskedFields, never from the value (AN-083). */
function LinkedTickets({ tickets }: { tickets: readonly RiskTicket[] }) {
  const t = useT();
  return (
    <Window id="ueba.risk.tickets" title={t("ueba.risk.ticketsTitle")} icon="queue">
      {tickets.length === 0 ? (
        <p className={styles.muted}>{t("ueba.risk.ticketsEmpty")}</p>
      ) : (
        <ul className={styles.linkList}>
          {tickets.map((ticket) => (
            <li key={ticket.id} className={styles.linkItem}>
              <WorkItemLink ticketId={ticket.id} className={styles.mono} />
              <span className={styles.linkTitle}>
                {isMasked(ticket, "title") ? <CidPlaceholder /> : ticket.title}
              </span>
              <Classification value={ticket.classification} />
              {ticket.via.map((via) => (
                <Chip key={via} tone="neutral" dashed>
                  {t(`ueba.risk.via.${via}`)}
                </Chip>
              ))}
            </li>
          ))}
        </ul>
      )}
    </Window>
  );
}

function LinkedEntities({ entities }: { entities: readonly RiskEntity[] }) {
  const t = useT();
  return (
    <Window id="ueba.risk.entities" title={t("ueba.risk.entitiesTitle")} icon="context">
      {entities.length === 0 ? (
        <p className={styles.muted}>{t("ueba.risk.entitiesEmpty")}</p>
      ) : (
        <ul className={styles.linkList}>
          {entities.map((entity) => {
            const edge = t(`ueba.edge.${EDGES.has(entity.edgeKind) ? entity.edgeKind : "other"}`);
            return (
              <li key={`${entity.id}-${entity.edgeKind}`} className={styles.linkItem}>
                <EntityLink entityId={entity.id}>{entity.displayName}</EntityLink>
                <span className={styles.muted}>{t(`entityKind.${entity.kind}`)}</span>
                <span className={styles.muted}>
                  {t(entity.outgoing ? "ueba.risk.edge.outgoing" : "ueba.risk.edge.incoming", {
                    edge,
                  })}
                </span>
              </li>
            );
          })}
        </ul>
      )}
    </Window>
  );
}

function OpenCase({
  userId,
  band,
  onClose,
}: {
  userId: string;
  band: RiskScore["band"];
  onClose: () => void;
}) {
  const t = useT();
  const navigate = useNavigate();
  const open = useOpenCase(userId);
  const reasonId = useId();
  const priorityId = useId();
  const [reason, setReason] = useState("");
  const [priority, setPriority] = useState<Priority | "band">("band");
  const [missing, setMissing] = useState(false);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    const text = reason.trim();
    if (text === "") {
      setMissing(true);
      return;
    }
    setMissing(false);
    open.mutate(
      { reason: text, ...(priority === "band" ? {} : { priority }) },
      {
        onSuccess: (ticket) =>
          void navigate({ to: routePaths.ticket, params: { ticketId: ticket.id } }),
      },
    );
  };

  return (
    <Window id="ueba.risk.case" title={t("ueba.case.title")} icon="alert" initiallyActive>
      <form className={styles.form} onSubmit={submit} noValidate>
        <p className={styles.muted}>{t("ueba.case.intro")}</p>
        <label htmlFor={reasonId} className={styles.label}>
          {t("ueba.case.reason")}
        </label>
        <textarea
          id={reasonId}
          className={`${bevelSunken} ${styles.input}`}
          rows={4}
          maxLength={REASON_MAX}
          required
          aria-invalid={missing}
          value={reason}
          onChange={(event) => setReason(event.target.value)}
        />
        {missing ? (
          <p role="alert" className={styles.error}>
            {t("ueba.case.reasonRequired")}
          </p>
        ) : null}
        <label htmlFor={priorityId} className={styles.label}>
          {t("ueba.case.priority")}
        </label>
        <select
          id={priorityId}
          className={`${bevelSunken} ${styles.input}`}
          value={priority}
          onChange={(event) => setPriority(event.target.value as Priority | "band")}
        >
          <option value="band">
            {t("ueba.case.priority.band", { band: t(`ueba.band.${band}`) })}
          </option>
          {PRIORITIES.map((p) => (
            <option key={p} value={p}>
              {t(`ueba.case.priority.${p}`)}
            </option>
          ))}
        </select>
        {open.isError ? (
          <p role="alert" className={styles.error}>
            {t(caseErrorKey(open.error))}
          </p>
        ) : null}
        <div className={styles.formActions}>
          <Button type="submit" variant="primary" disabled={open.isPending}>
            {open.isPending ? t("ueba.case.submitting") : t("ueba.case.submit")}
          </Button>
          <Button type="button" onClick={onClose}>
            {t("ueba.case.cancel")}
          </Button>
        </div>
      </form>
    </Window>
  );
}

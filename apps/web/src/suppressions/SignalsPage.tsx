import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import type { ListSignalsParams, SignalDisposition } from "@vibesoar/contracts-ts";
import { useState } from "react";

import { EntityLink, isEntityId } from "../entities";
import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import { routePaths } from "../shell/paths";
import { Button, PageHeader, Window } from "../ui";
import {
  signalQueryOptions,
  signalsQueryOptions,
  suppressionQueryOptions,
  type Signal,
} from "./api";
import { When, useWhen } from "./parts";
import { signalPath, signalsPath, suppressionPath } from "./paths";
import { SuppressSimilar } from "./SuppressSimilar";
import styles from "./Suppressions.module.css";

const DISPOSITIONS: readonly SignalDisposition[] = [
  "new",
  "suppressed",
  "correlated",
  "false_positive",
];
const SOURCE_RE = /^[a-z][a-z0-9_-]{1,63}$/;
const SUPPRESSION_RE = /^SUP-[1-9][0-9]{0,8}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export interface SignalsSearch {
  disposition?: SignalDisposition | undefined;
  sourceId?: string | undefined;
  suppressionId?: string | undefined;
}

export function validateSignalsSearch(search: Record<string, unknown>): SignalsSearch {
  const out: SignalsSearch = {};
  const { disposition, sourceId, suppressionId } = search;
  if (
    typeof disposition === "string" &&
    (DISPOSITIONS as readonly string[]).includes(disposition)
  ) {
    out.disposition = disposition as SignalDisposition;
  }
  if (typeof sourceId === "string" && SOURCE_RE.test(sourceId)) out.sourceId = sourceId;
  if (typeof suppressionId === "string" && SUPPRESSION_RE.test(suppressionId)) {
    out.suppressionId = suppressionId;
  }
  return out;
}

export function paramsOf(search: SignalsSearch, cursor?: string): ListSignalsParams {
  return {
    ...(search.disposition === undefined ? {} : { disposition: [search.disposition] }),
    ...(search.sourceId === undefined ? {} : { sourceId: [search.sourceId] }),
    ...(search.suppressionId === undefined ? {} : { suppressionId: search.suppressionId }),
    ...(cursor === undefined ? {} : { cursor }),
    limit: 50,
  };
}

/** "Suppressed by SUP-12 until 27 Nov 2026" (the expiry read from the suppression). */
export function SuppressedBy({ suppressionId }: { suppressionId: string }) {
  const t = useT();
  const when = useWhen();
  const found = useQuery(suppressionQueryOptions(suppressionId));
  const expires = found.data?.suppression.expiresAt;
  const text =
    expires === undefined
      ? t("suppressions.suppressedBy", { id: suppressionId })
      : t("suppressions.suppressedByUntil", { id: suppressionId, date: when(expires) });
  return (
    <Link to={suppressionPath} params={{ suppressionId }} data-testid="suppressed-by">
      {text}
    </Link>
  );
}

function Disposition({ signal }: { signal: Signal }) {
  const t = useT();
  if (signal.suppressionId !== null && signal.suppressionId !== undefined) {
    return <SuppressedBy suppressionId={signal.suppressionId} />;
  }
  return <span>{t(`suppressions.disposition.${signal.disposition}`)}</span>;
}

function Entities({ refs }: { refs: readonly string[] }) {
  return (
    <span className={styles.row}>
      {refs.map((ref) =>
        isEntityId(ref) ? (
          <EntityLink key={ref} entityId={ref} />
        ) : (
          <span key={ref} className={styles.code}>
            {ref}
          </span>
        ),
      )}
    </span>
  );
}

/**
 * The signal view (FT-030): the signals of the sources, newest first, filtered by
 * disposition, source or the suppression that matched them (`GET /signals?suppressionId=`),
 * and one signal with "Suppress similar" and "Suppressed by SUP-n until …". Read under the
 * API's rules: unlinked signals only for the triage teams and SOC leads (ADR 0013).
 */
export function SignalsPage() {
  const t = useT();
  const search: SignalsSearch = useSearch({ strict: false });
  const navigate = useNavigate();
  const [cursors, setCursors] = useState<string[]>([]);
  const first = useQuery(signalsQueryOptions(paramsOf(search)));
  const set = (patch: Partial<SignalsSearch>) => {
    setCursors([]);
    void navigate({
      to: signalsPath,
      search: validateSignalsSearch({ ...search, ...patch } as Record<string, unknown>),
    });
  };
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[
          { label: t("suppressions.breadcrumb") },
          { label: t("suppressions.signals.title") },
        ]}
        title={t("suppressions.signals.title")}
        description={t("suppressions.signals.intro")}
      />
      <Window id="signals.list" title={t("suppressions.signals.title")} icon="list" initiallyActive>
        <div className={styles.stack}>
          <div className={styles.row}>
            <label className={styles.field}>
              {t("suppressions.signals.filter.disposition")}
              <select
                value={search.disposition ?? ""}
                onChange={(e) =>
                  set({
                    disposition: (e.target.value || undefined) as SignalDisposition | undefined,
                  })
                }
              >
                <option value="">{t("suppressions.signals.filter.all")}</option>
                {DISPOSITIONS.map((d) => (
                  <option key={d} value={d}>
                    {t(`suppressions.disposition.${d}`)}
                  </option>
                ))}
              </select>
            </label>
            <label className={styles.field}>
              {t("suppressions.signals.filter.source")}
              <input
                value={search.sourceId ?? ""}
                maxLength={64}
                onChange={(e) => set({ sourceId: e.target.value.trim() || undefined })}
              />
            </label>
            {search.suppressionId === undefined ? null : (
              <span className={styles.row}>
                {t("suppressions.signals.filter.bySuppression", { id: search.suppressionId })}
                <Button size="small" onClick={() => set({ suppressionId: undefined })}>
                  {t("suppressions.signals.filter.all")}
                </Button>
              </span>
            )}
          </div>
          <SignalRows query={first} />
          {cursors.map((cursor) => (
            <MoreRows key={cursor} search={search} cursor={cursor} />
          ))}
          <MoreButton
            search={search}
            next={cursors.length === 0 ? first.data?.nextCursor : undefined}
            cursors={cursors}
            onMore={(cursor) => setCursors((c) => [...c, cursor])}
          />
        </div>
      </Window>
    </div>
  );
}

function MoreRows({ search, cursor }: { search: SignalsSearch; cursor: string }) {
  const page = useQuery(signalsQueryOptions(paramsOf(search, cursor)));
  return <SignalRows query={page} />;
}

function MoreButton({
  search,
  next,
  cursors,
  onMore,
}: {
  search: SignalsSearch;
  next: string | null | undefined;
  cursors: string[];
  onMore: (cursor: string) => void;
}) {
  const t = useT();
  const last = cursors[cursors.length - 1];
  const page = useQuery({
    ...signalsQueryOptions(paramsOf(search, last)),
    enabled: last !== undefined,
  });
  const cursor = last === undefined ? next : page.data?.nextCursor;
  if (cursor === null || cursor === undefined) return null;
  return (
    <div className={styles.actions}>
      <Button onClick={() => onMore(cursor)}>{t("suppressions.signals.more")}</Button>
    </div>
  );
}

function SignalRows({
  query,
}: {
  query: {
    data?: { items: Signal[] } | undefined;
    isPending: boolean;
    isError: boolean;
    error: unknown;
  };
}) {
  const t = useT();
  if (query.isPending) return <p role="status">{t("suppressions.loading")}</p>;
  if (query.isError) {
    const forbidden = query.error instanceof ApiError && query.error.status === 403;
    return (
      <p role="alert" className={styles.error}>
        {t(forbidden ? "suppressions.forbidden" : "suppressions.loadError")}
      </p>
    );
  }
  const items = query.data?.items ?? [];
  if (items.length === 0) return <p className={styles.muted}>{t("suppressions.signals.empty")}</p>;
  return (
    <div className={styles.scroll}>
      <table className={styles.table}>
        <thead>
          <tr>
            <th scope="col">{t("suppressions.signals.col.received")}</th>
            <th scope="col">{t("suppressions.signals.col.source")}</th>
            <th scope="col">{t("suppressions.signals.col.severity")}</th>
            <th scope="col">{t("suppressions.signals.col.title")}</th>
            <th scope="col">{t("suppressions.signals.col.state")}</th>
          </tr>
        </thead>
        <tbody>
          {items.map((signal) => (
            <tr key={signal.id} data-signal-id={signal.id}>
              <td>
                <When iso={signal.receivedAt} />
              </td>
              <td className={styles.code}>{signal.sourceId}</td>
              <td>{t(`suppressions.severity.${signal.severity}`)}</td>
              <td>
                <Link to={signalPath} params={{ signalId: signal.id }}>
                  {signal.title}
                </Link>
              </td>
              <td>
                <Disposition signal={signal} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function SignalPage() {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const raw = params["signalId"];
  const signalId = typeof raw === "string" && UUID_RE.test(raw) ? raw : "";
  const found = useQuery({ ...signalQueryOptions(signalId), enabled: signalId !== "" });
  const signal = found.data;
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[
          { label: t("suppressions.breadcrumb") },
          { label: t("suppressions.signals.title"), href: signalsPath },
          { label: signal?.title ?? t("suppressions.signal.title") },
        ]}
        title={signal?.title ?? t("suppressions.signal.title")}
      />
      {signalId === "" || found.isError ? (
        <p role="alert" className={styles.error}>
          {t("suppressions.signal.notFound")}
        </p>
      ) : null}
      {found.isPending && signalId !== "" ? <p role="status">{t("suppressions.loading")}</p> : null}
      {signal === undefined ? null : (
        <Window
          id="signals.signal"
          title={t("suppressions.signal.title")}
          icon="alert"
          initiallyActive
        >
          <div className={styles.stack}>
            <dl className={styles.facts}>
              <dt>{t("suppressions.signals.col.source")}</dt>
              <dd className={styles.code}>{signal.sourceId}</dd>
              <dt>{t("suppressions.signal.externalId")}</dt>
              <dd className={styles.code}>{signal.externalId}</dd>
              <dt>{t("suppressions.dialog.kinds")}</dt>
              <dd>{t(`suppressions.kind.${signal.kind}`)}</dd>
              <dt>{t("suppressions.signals.col.severity")}</dt>
              <dd>{t(`suppressions.severity.${signal.severity}`)}</dd>
              <dt>{t("suppressions.signal.observed")}</dt>
              <dd>
                <When iso={signal.observedAt} />
              </dd>
              <dt>{t("suppressions.signal.received")}</dt>
              <dd>
                <When iso={signal.receivedAt} />
              </dd>
              <dt>{t("suppressions.signal.entities")}</dt>
              <dd>
                <Entities refs={signal.entityRefs ?? []} />
              </dd>
              <dt>{t("suppressions.signals.col.state")}</dt>
              <dd>
                <Disposition signal={signal} />
              </dd>
              {signal.ticketId === null || signal.ticketId === undefined ? null : (
                <>
                  <dt>{t("suppressions.signal.workItem")}</dt>
                  <dd>
                    <Link to={routePaths.ticket} params={{ ticketId: signal.ticketId }}>
                      {signal.ticketId}
                    </Link>
                  </dd>
                </>
              )}
            </dl>
            <SuppressSimilar signal={signal} />
            <Link to={signalsPath}>{t("suppressions.signal.back")}</Link>
          </div>
        </Window>
      )}
    </div>
  );
}

import { useQuery } from "@tanstack/react-query";

import { capabilitiesQueryOptions } from "../capabilities/api";
import { capabilityHref, capabilityRoutePaths } from "../capabilities/paths";
import { formatDateTime } from "../findings/shared";
import { meQueryOptions } from "../home/queries";
import { useLocale, useT, type Translate } from "../i18n";
import { InAppLink } from "../ui";
import { maySeeSources } from "./access";
import styles from "./Admin.module.css";
import { sourceStatsQueryOptions, type SourceStatsData } from "./api";
import { needsAttention } from "./chart";

/** `DEGRADED_ERROR_RATE` and `DEGRADED_LAG_SECONDS` in vibesoar_api.signals.stats. */
export const ERROR_RATE_LIMIT = 0.05;
export const LAG_LIMIT_SECONDS = 15 * 60;

/** The id of a source's Bronze card on its capability page; `#source-<id>` links to it. */
export function sourceCardId(sourceId: string): string {
  return `source-${sourceId}`;
}

function percent(rate: number, locale: string): string {
  return new Intl.NumberFormat(locale, { style: "percent", maximumFractionDigits: 1 }).format(rate);
}

function lagText(seconds: number, t: Translate): string {
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return t("admin.lag.minutes", { minutes });
  return t("admin.lag.hours", { hours: Math.floor(minutes / 60), minutes: minutes % 60 });
}

/**
 * Why a source is not healthy, most telling first. Empty for a healthy source; a source
 * the API marks unhealthy without a visible cause reads its state.
 */
export function attentionReasons(source: SourceStatsData, t: Translate, locale: string): string[] {
  if (!needsAttention(source)) return [];
  const reasons: string[] = [];
  if (source.state === "circuit_open") reasons.push(t("admin.reason.paused"));
  if (source.received === 0 && source.errors > 0) {
    reasons.push(t("admin.reason.allRejected", { count: source.errors }));
  } else if (source.errorRate >= ERROR_RATE_LIMIT) {
    reasons.push(
      t("admin.reason.errorRate", {
        rate: percent(source.errorRate, locale),
        limit: percent(ERROR_RATE_LIMIT, locale),
      }),
    );
  }
  if (source.lastReceivedAt === null) {
    if (source.errors === 0) reasons.push(t("admin.reason.nothing"));
  } else if (source.state === "down") {
    reasons.push(t("admin.reason.silent", { time: formatDateTime(source.lastReceivedAt, locale) }));
  }
  if (source.lagSeconds != null && source.lagSeconds >= LAG_LIMIT_SECONDS) {
    reasons.push(
      t("admin.reason.lag", {
        lag: lagText(source.lagSeconds, t),
        limit: lagText(LAG_LIMIT_SECONDS, t),
      }),
    );
  }
  if (reasons.length === 0) {
    reasons.push(t("admin.reason.state", { state: t(`admin.state.${source.state}`) }));
  }
  return reasons;
}

/** Unhealthy first (down and paused before degraded), then by product name. */
const SEVERITY: Readonly<Record<SourceStatsData["state"], number>> = {
  down: 0,
  circuit_open: 1,
  degraded: 2,
  ok: 3,
};

export function byAttention(a: SourceStatsData, b: SourceStatsData): number {
  return SEVERITY[a.state] - SEVERITY[b.state] || a.product.localeCompare(b.product);
}

export interface SourceAttention {
  sourceId: string;
  product: string;
  state: SourceStatsData["state"];
  reasons: string[];
}

export interface SourcesAttentionResult {
  /** `false` for roles without the sources view: nothing was requested. */
  allowed: boolean;
  isPending: boolean;
  isError: boolean;
  /** The sources that need attention, the most urgent first. */
  sources: SourceAttention[];
}

/**
 * The sources that need attention in the last 24 hours, for the home page (WP3). Only
 * `platform_admin` and `soc_lead` ask the API; everyone else gets `allowed: false`.
 * Shares the cache of the sources page's "Last 24 hours".
 *
 * "Which source needs attention, and why": the sources dashboard's summary and a small
 * widget for the home page (WP3). The reasons mirror the API's health rule
 * (`vibesoar_api.signals.stats.health`): rejected items, lag, silence, paused connector.
 * Counts and health only, never business data.
 */
export function useSourcesNeedingAttention(): SourcesAttentionResult {
  const t = useT();
  const locale = useLocale();
  const me = useQuery(meQueryOptions);
  const allowed = me.data !== undefined && maySeeSources(me.data.user.roles);
  const stats = useQuery({ ...sourceStatsQueryOptions("hour"), enabled: allowed });
  const sources = (stats.data?.sources ?? [])
    .filter(needsAttention)
    .sort(byAttention)
    .map((source) => ({
      sourceId: source.sourceId,
      product: source.product,
      state: source.state,
      reasons: attentionReasons(source, t, locale),
    }));
  return {
    allowed,
    isPending: me.isPending || (allowed && stats.isPending),
    isError: me.isError || stats.isError,
    sources,
  };
}

/**
 * "Microsoft Sentinel needs attention: …", linked to the source's Bronze card on its
 * capability page (NB-070: the sources dashboard merged into Platform › Capabilities).
 */
export function SourceAttentionLine({ source }: { source: SourceAttention }) {
  const t = useT();
  const capabilities = useQuery({ ...capabilitiesQueryOptions, retry: false });
  const home = capabilities.data?.find((summary) =>
    (summary.sourceIds ?? []).includes(source.sourceId),
  )?.capability;
  return (
    <>
      <InAppLink
        href={
          home === undefined
            ? capabilityRoutePaths.list
            : `${capabilityHref(home)}#${sourceCardId(source.sourceId)}`
        }
      >
        {t("admin.attention.source", { source: source.product })}
      </InAppLink>{" "}
      <span className={styles.attentionState}>{t(`admin.state.${source.state}`)}</span>{" "}
      <span>{source.reasons.join(" ")}</span>
    </>
  );
}

/**
 * The list of sources that need attention, for the home page (WP3) and the top of the
 * sources page. Renders nothing while loading, on failure or for other roles; "All
 * sources are healthy." when `showHealthy` and there is nothing to do.
 */
export function SourcesAttention({ showHealthy = false }: { showHealthy?: boolean }) {
  const t = useT();
  const result = useSourcesNeedingAttention();
  if (!result.allowed || result.isPending || result.isError) return null;
  if (result.sources.length === 0) {
    return showHealthy ? <p className={styles.muted}>{t("admin.attention.none")}</p> : null;
  }
  return <AttentionList sources={result.sources} />;
}

export function AttentionList({ sources }: { sources: readonly SourceAttention[] }) {
  const t = useT();
  return (
    <ul className={styles.attentionList} aria-label={t("admin.attention.title")}>
      {sources.map((source) => (
        <li key={source.sourceId}>
          <SourceAttentionLine source={source} />
        </li>
      ))}
    </ul>
  );
}

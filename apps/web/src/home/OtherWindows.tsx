import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";

import { AttentionList, attentionReasons, byAttention } from "../admin/attention";
import { CanaryList } from "../admin/CanaryHealth";
import { needsAttention } from "../admin/chart";
import { useFlowsWaitingForPromotion, WaitingList } from "../flows/waiting";
import { useLocale, useT } from "../i18n";
import { PORTAL_PATHS } from "../portal/paths";
import { PHISHING_PRESET } from "../portal/report";
import { routePaths } from "../shell/paths";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import { Window } from "../ui";
import { HOME_WINDOW } from "./cards";
import styles from "./Home.module.css";
import { LoadState } from "./parts";
import { myRequestsQueryOptions, sourceHealthQueryOptions, type MyRequest } from "./queries";
import { sourcesNeedingAttention } from "./stats";

/** The portal's own start entries (src/portal/PortalHome.tsx), by its paths and words. */
const PORTAL_ENTRIES = [
  { id: "phishing", to: PORTAL_PATHS.report, search: { category: PHISHING_PRESET } },
  { id: "report", to: PORTAL_PATHS.report },
  { id: "access", to: PORTAL_PATHS.access },
  { id: "firewall", to: PORTAL_PATHS.firewall },
  { id: "requests", to: PORTAL_PATHS.requests },
] as const;

/**
 * The employee's home: the portal start, as a window. With My requests it is the home of
 * staff without a business role (ADR 0012, RD-012).
 */
export function PortalStart() {
  const t = useT();
  return (
    <Window id={HOME_WINDOW.portal} title={t("portal.home.title")} icon="key" initiallyActive>
      <p className={styles.muted}>{t("portal.home.intro")}</p>
      <ul className={styles.entries}>
        {PORTAL_ENTRIES.map((entry) => (
          <li key={entry.id} className={styles.entry}>
            <Link
              to={entry.to}
              {...("search" in entry ? { search: entry.search } : {})}
              className={styles.entryLink}
              aria-describedby={`home-portal-${entry.id}`}
            >
              {t(`portal.home.${entry.id}`)}
            </Link>
            <span id={`home-portal-${entry.id}`} className={styles.tileDetail}>
              {t(`portal.home.${entry.id}Hint`)}
            </span>
          </li>
        ))}
      </ul>
      <p className={styles.muted}>{t("portal.home.urgent")}</p>
    </Window>
  );
}

const REQUEST_STATES = new Set([
  "new",
  "triage",
  "converted",
  "open",
  "waiting_for_approval",
  "approved",
  "rejected",
  "implemented",
  "closed",
]);

function requestState(t: (key: string) => string, request: MyRequest): string {
  return REQUEST_STATES.has(request.state)
    ? t(`home.requestState.${request.state}`)
    : request.state;
}

/** The caller's own requests: with the portal start, the home of staff without a business role (ADR 0012). */
export function MyRequests() {
  const t = useT();
  const query = useQuery(myRequestsQueryOptions);
  const items = query.data?.items ?? [];
  return (
    <Window id={HOME_WINDOW.requests} title={t("home.requests.title")} icon="list">
      <LoadState query={query} />
      {query.data !== undefined &&
        (items.length === 0 ? (
          <p className={styles.muted}>{t("home.requests.none")}</p>
        ) : (
          <ul className={styles.requests}>
            {items.map((request) => (
              <li key={request.ticketId} className={styles.request}>
                <span className={styles.requestTitle}>
                  {isMasked(request, "title") ? <CidPlaceholder /> : request.title}
                </span>
                <span className={styles.muted}>
                  {t("home.requests.item", {
                    id: request.ticketId,
                    state: requestState(t, request),
                  })}
                </span>
              </li>
            ))}
          </ul>
        ))}
      <ul className={styles.links}>
        <li>
          <Link to={routePaths.portalRequests}>{t("home.requests.all")}</Link>
        </li>
        <li>
          <Link to={routePaths.portalReport}>{t("home.nav.portalReport")}</Link>
        </li>
      </ul>
    </Window>
  );
}

/** Sources that need attention: with Flows waiting and PROD canaries, a window for the people who run the pipeline (RD-012). */
export function Sources() {
  const t = useT();
  const locale = useLocale();
  const query = useQuery(sourceHealthQueryOptions);
  const states = query.data?.sources.map((source) => source.state) ?? [];
  const attention = sourcesNeedingAttention(states);
  /** Which sources, and why: the same list as the top of the sources dashboard. */
  const named = (query.data?.sources ?? [])
    .filter(needsAttention)
    .sort(byAttention)
    .map((source) => ({
      sourceId: source.sourceId,
      product: source.product,
      state: source.state,
      reasons: attentionReasons(source, t, locale),
    }));
  return (
    <Window id={HOME_WINDOW.sources} title={t("home.sources.title")} icon="plug" initiallyActive>
      <div className={styles.stack}>
        <LoadState query={query} />
        {query.data !== undefined && (
          <>
            <p>
              {t("home.sources.healthy", {
                healthy: states.length - attention,
                total: states.length,
              })}
            </p>
            {attention > 0 && (
              <p className={styles.attention}>
                {t("home.sources.attention", { count: attention })}
              </p>
            )}
            {named.length > 0 && <AttentionList sources={named} />}
          </>
        )}
        <p className={styles.more}>
          <Link to={routePaths.adminSources}>{t("home.sources.link")}</Link>
        </p>
      </div>
    </Window>
  );
}

/**
 * Flow versions in TEST that wait for the caller's promotion (platform admins who did not
 * write or deploy them), each linked straight to the version's "Promote to PROD". Nothing
 * for other roles, while loading, on failure or when nothing waits.
 */
export function FlowsWaiting() {
  const t = useT();
  const result = useFlowsWaitingForPromotion();
  if (!result.allowed || result.isPending || result.isError || result.versions.length === 0) {
    return null;
  }
  return (
    <Window
      id={HOME_WINDOW.flows}
      title={t("flows.waiting.title", { count: result.versions.length })}
      icon="decide"
      initiallyActive
    >
      <p className={styles.muted}>{t("flows.waiting.intro")}</p>
      <WaitingList versions={result.versions} />
    </Window>
  );
}

/** Canary health of PROD (LV-021): what is degraded or failing, with "Roll back". */
export function Canaries({ roles }: { roles: readonly string[] }) {
  const t = useT();
  return (
    <Window
      id={HOME_WINDOW.canaries}
      title={t("admin.canary.homeTitle")}
      icon="seal"
      initiallyActive
    >
      <CanaryList roles={roles} headingLevel={3} attentionOnly />
      <p className={styles.more}>
        <Link to={routePaths.adminFlows}>{t("admin.canary.homeLink")}</Link>
      </p>
    </Window>
  );
}

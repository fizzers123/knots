import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useId } from "react";

import { DateTime } from "../findings/shared";
import { useT } from "../i18n";
import { meQueryOptions } from "../ticket/queries";
import { flowsQueryOptions } from "./api";
import styles from "./Flows.module.css";
import { ShortSha } from "./parts";
import { flowRoutePaths } from "./paths";
import { flowAccess, versionsWaitingForPromotion, type WaitingVersion } from "./permissions";

/** The hash of the version page that focuses "Promote to PROD". */
export const PROMOTE_HASH = "promote";

export interface WaitingForPromotionResult {
  /** `false` unless the caller manages flows (`platform_admin`): nothing was requested. */
  allowed: boolean;
  isPending: boolean;
  isError: boolean;
  versions: WaitingVersion[];
}

/**
 * The versions the caller may review and promote; for the home page (WP3): in TEST, a
 * passing report at 100% coverage, not written or deployed by the caller. The link opens
 * the version page with "Promote to PROD" focused, one click from the dialog; the version
 * page keeps every check (hashes, the report endpoint) and the API decides (four-eyes,
 * NFR-05).
 */
export function useFlowsWaitingForPromotion(): WaitingForPromotionResult {
  const me = useQuery(meQueryOptions);
  const allowed = flowAccess(me.data?.user.roles) === "manage";
  const flows = useQuery({ ...flowsQueryOptions, enabled: allowed });
  return {
    allowed,
    isPending: me.isPending || (allowed && flows.isPending),
    isError: me.isError || flows.isError,
    versions: versionsWaitingForPromotion(flows.data ?? [], me.data?.user.id),
  };
}

/** "Review and promote Defender XDR alerts v2": straight to the version's promote button. */
export function PromoteLink({ version }: { version: WaitingVersion }) {
  const t = useT();
  return (
    <Link
      to={flowRoutePaths.version}
      params={{ flowId: version.flowId, version: String(version.version) }}
      hash={PROMOTE_HASH}
    >
      {t("flows.waiting.link", { name: version.flowName, version: version.version })}
    </Link>
  );
}

export function WaitingList({ versions }: { versions: readonly WaitingVersion[] }) {
  const t = useT();
  return (
    <ul className={styles.waitingList}>
      {versions.map((version) => (
        <li key={`${version.flowId}-${String(version.version)}`}>
          <PromoteLink version={version} /> <ShortSha sha={version.commitSha} />{" "}
          <span className={styles.muted}>
            {t("flows.waiting.meta", {
              author: version.author,
              deployer: version.deployedBy ?? t("flows.none"),
            })}{" "}
            <DateTime iso={version.deployedAt} />
          </span>
        </li>
      ))}
    </ul>
  );
}

/**
 * "Waiting for your promotion" with one link per version, or nothing (other roles, while
 * loading, on failure, or when nothing waits).
 */
export function FlowsWaitingForPromotion({ headingLevel = 2 }: { headingLevel?: 2 | 3 }) {
  const t = useT();
  const headingId = useId();
  const result = useFlowsWaitingForPromotion();
  if (!result.allowed || result.isPending || result.isError || result.versions.length === 0) {
    return null;
  }
  const Heading = headingLevel === 2 ? "h2" : "h3";
  return (
    <section className={styles.waiting} aria-labelledby={headingId}>
      <Heading id={headingId} className={styles.h2}>
        {t("flows.waiting.title", { count: result.versions.length })}
      </Heading>
      <p className={styles.muted}>{t("flows.waiting.intro")}</p>
      <WaitingList versions={result.versions} />
    </section>
  );
}

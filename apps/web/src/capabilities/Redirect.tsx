import { useQuery } from "@tanstack/react-query";
import { useLocation, useRouter } from "@tanstack/react-router";
import { useEffect, type ReactNode } from "react";

import { useT } from "../i18n";
import { legacyQueryOptions } from "./api";
import { notebookAddress, notebookHref, type NotebookView } from "./paths";
import styles from "./Capabilities.module.css";

/**
 * The old Sources, Flows and Connectors URLs (ADR 0021 section 8): a list goes to
 * Platform › Capabilities, one flow or connector (its versions, diff, evidence and
 * actions) to the notebook that continues it, through NB-017's mapping
 * (`resolveLegacyNotebook`). Every id is checked with its pattern before it is asked for,
 * and the answer's notebook id again before it becomes a link (GP-013). A flow or
 * connector without a notebook (ingest, correlate and route flows, the code connectors)
 * keeps its old page in place, so nothing becomes unreachable.
 */
export interface LegacyTarget {
  flowId?: string | undefined;
  connectorId?: string | undefined;
  actionId?: string | undefined;
  version?: number | undefined;
  view?: NotebookView | undefined;
  /** The old page's own search (`?against=`, `?from=&to=`), carried over. */
  search?: Readonly<Record<string, unknown>>;
}

function queryOf(target: LegacyTarget) {
  if (target.flowId !== undefined) {
    return {
      flowId: target.flowId,
      ...(target.version === undefined ? {} : { version: target.version }),
    };
  }
  if (target.connectorId !== undefined) {
    return {
      connectorId: target.connectorId,
      ...(target.actionId === undefined ? {} : { actionId: target.actionId }),
      ...(target.version === undefined ? {} : { version: target.version }),
    };
  }
  return undefined;
}

/** Where the notebook page goes for an old URL, or `undefined` if the answer is no notebook id. */
export function redirectHref(target: LegacyTarget, notebookId: string, version?: number | null) {
  const address = notebookAddress(notebookId);
  if (address === undefined) return undefined;
  return notebookHref(address, {
    ...(target.search ?? {}),
    ...(target.flowId === undefined ? {} : { flow: target.flowId }),
    ...(target.connectorId === undefined ? {} : { connector: target.connectorId }),
    ...(target.actionId === undefined ? {} : { action: target.actionId }),
    ...(target.view === undefined ? {} : { view: target.view }),
    ...(version == null ? {} : { version }),
  });
}

/** The hash goes along: "#promote" focuses the promote button (flows/waiting.tsx). */
function withHash(href: string, hash: string): string {
  return hash === "" ? href : `${href}#${hash}`;
}

/**
 * Resolves `target` and replaces the URL with the notebook page. `fallback` (the old
 * page) stays when there is no notebook for it or the mapping cannot be read.
 */
export function LegacyRedirect({
  target,
  fallback,
}: {
  target: LegacyTarget;
  fallback: ReactNode;
}) {
  const t = useT();
  const router = useRouter();
  const hash = useLocation({ select: (location) => location.hash });
  const query = queryOf(target);
  const mapping = useQuery({
    ...legacyQueryOptions(query ?? { flowId: "-" }),
    enabled: query !== undefined,
    retry: false,
  });
  const href =
    mapping.data === undefined
      ? undefined
      : redirectHref(target, mapping.data.notebookId, mapping.data.version ?? target.version);
  useEffect(() => {
    if (href === undefined) return;
    void router.navigate({ href: withHash(href, hash), replace: true });
  }, [href, hash, router]);
  if (query === undefined || mapping.isError || (mapping.isSuccess && href === undefined)) {
    return <>{fallback}</>;
  }
  return (
    <p role="status" className={styles.muted}>
      {t("capabilities.redirect.opening")}
    </p>
  );
}

import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";

import { EntityLink } from "../entities";
import { useLocale, useT } from "../i18n";
import { ApiError } from "../shell/api";
import { bevelRaised, mono } from "../styles/classes";
import { Button, Chip } from "../ui";
import { CriticalityBadge, EnvironmentBadge } from "./badges";
import { hostState, isStale, lastSyncOf, syncAge } from "./format";
import styles from "./Inventory.module.css";
import { ticketServicesQueryOptions, type HostContext, type TicketServices } from "./queries";

/** The current time, refreshed every minute, so the sync age stays true. */
function useNow(intervalMs = 60_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(timer);
  }, [intervalMs]);
  return now;
}

export interface AffectedHostsPanelProps {
  ticketId: string;
  /** The panel's heading level; the ticket's main column uses 2. */
  headingLevel?: 2 | 3;
  /**
   * Render nothing while loading, when the work item has no host or the caller may not
   * read them (403, 404). Work items without hosts by nature (requests, reports) use it,
   * so they do not show an empty panel.
   */
  hideWhenEmpty?: boolean;
}

/**
 * "Affected hosts" on a work item (KN-022): each host with its service instance and
 * environment, its service with AA id and criticality, and the service owner. A CMDB
 * outage degrades this panel only (NFR-12): the ticket page renders it in its own slot
 * and error boundary, and the query is separate from the ticket and its context.
 */
export function AffectedHostsPanel({
  ticketId,
  headingLevel = 2,
  hideWhenEmpty = false,
}: AffectedHostsPanelProps) {
  const t = useT();
  const titleId = useId();
  const query = useQuery(ticketServicesQueryOptions(ticketId));
  const Title = headingLevel === 2 ? "h2" : "h3";
  const hosts = query.data?.hosts ?? [];
  const forbidden =
    query.error instanceof ApiError && (query.error.status === 403 || query.error.status === 404);
  if (hideWhenEmpty && (query.isPending || forbidden || (query.isSuccess && hosts.length === 0))) {
    return null;
  }

  let body;
  if (query.isPending) {
    body = (
      <p className={styles.muted} role="status">
        {t("inventory.hosts.loading")}
      </p>
    );
  } else if (query.isError) {
    const hidden =
      query.error instanceof ApiError && (query.error.status === 403 || query.error.status === 404);
    body = hidden ? (
      <p className={styles.muted}>{t("inventory.hosts.hidden")}</p>
    ) : (
      <p className={styles.error} role="alert">
        {t("inventory.hosts.error")}{" "}
        <Button size="small" onClick={() => void query.refetch()}>
          {t("common.retry")}
        </Button>
      </p>
    );
  } else {
    body = (
      <>
        <StatusNote data={query.data} />
        {hosts.length === 0 ? (
          <p className={styles.muted}>{t("inventory.hosts.empty")}</p>
        ) : (
          <ul className={styles.hosts} aria-label={t("inventory.hosts.listLabel", { ticketId })}>
            {hosts.map((host) => (
              <HostItem key={host.hostEntityId} host={host} />
            ))}
          </ul>
        )}
      </>
    );
  }

  return (
    <section
      className={`${styles.panel} ${bevelRaised}`}
      aria-labelledby={titleId}
      data-status={query.data?.status ?? (query.isError ? "error" : "loading")}
    >
      <div className={styles.panelTop}>
        <Title id={titleId} className={styles.panelTitle}>
          {t("inventory.hosts.title")}
        </Title>
        {query.data === undefined ? null : (
          <span className={styles.count}>
            {t("inventory.hosts.count", { count: hosts.length })}
          </span>
        )}
      </div>
      <p className={styles.muted}>{t("inventory.hosts.intro")}</p>
      {body}
    </section>
  );
}

function StatusNote({ data }: { data: TicketServices }) {
  const t = useT();
  const locale = useLocale();
  const now = useNow();
  const noteId = useId();
  if (data.status === "pending") {
    return (
      <p className={styles.notice} role="status">
        {t("inventory.status.pending")}
      </p>
    );
  }
  if (!isStale(data.status)) return null;
  const lastSync = lastSyncOf(data.hosts ?? []);
  const unavailable = data.status === "unavailable";
  return (
    <div className={styles.degraded} role="note" aria-labelledby={noteId}>
      <p id={noteId} className={styles.degradedTitle}>
        {t(unavailable ? "inventory.status.unavailableTitle" : "inventory.status.degradedTitle")}
      </p>
      <p>{t(unavailable ? "inventory.status.unavailableBody" : "inventory.status.degradedBody")}</p>
      <p className={styles.muted}>
        {lastSync === undefined ? (
          t("inventory.sync.never")
        ) : (
          <time dateTime={lastSync}>
            {t("inventory.sync.last", { age: syncAge(lastSync, now, locale, t) })}
          </time>
        )}{" "}
        {t("inventory.status.rest")}
      </p>
    </div>
  );
}

function HostItem({ host }: { host: HostContext }) {
  const t = useT();
  const locale = useLocale();
  const now = useNow();
  const state = hostState(host);
  const instance = host.serviceInstance ?? undefined;
  const service = host.service ?? undefined;
  const owner = host.owner ?? undefined;
  const stale = host.status === "degraded" && state === "known";

  return (
    <li className={styles.host} data-state={state}>
      <div className={styles.hostTop}>
        <span className={`${mono} ${styles.hostName}`}>
          <EntityLink entityId={host.hostEntityId}>{host.hostName}</EntityLink>
        </span>
        {instance === undefined ? null : <EnvironmentBadge environment={instance.environment} />}
        {state === "not_in_inventory" ? (
          <Chip tone="warning">{t("inventory.host.notInInventory")}</Chip>
        ) : null}
        {state === "instance_missing" ? (
          <Chip tone="warning">{t("inventory.host.instanceMissing")}</Chip>
        ) : null}
        {state === "no_data" ? <Chip dashed>{t("inventory.host.noData")}</Chip> : null}
        {stale && host.fetchedAt != null ? (
          <Chip dashed>
            <time dateTime={host.fetchedAt}>
              {t("inventory.sync.last", { age: syncAge(host.fetchedAt, now, locale, t) })}
            </time>
          </Chip>
        ) : null}
      </div>
      {state === "not_in_inventory" ? (
        <p className={styles.muted}>{t("inventory.host.notInInventoryHint")}</p>
      ) : null}
      {instance === undefined || service === undefined ? null : (
        <dl className={styles.facts}>
          <div className={styles.fact}>
            <dt>{t("inventory.field.serviceInstance")}</dt>
            <dd>
              <EntityLink entityId={instance.entityId}>
                <code className={mono}>{instance.id}</code> {instance.name}
              </EntityLink>
            </dd>
          </div>
          <div className={styles.fact}>
            <dt>{t("inventory.field.service")}</dt>
            <dd className={styles.inline}>
              <EntityLink entityId={service.entityId}>
                <code className={mono}>{service.id}</code> {service.name}
              </EntityLink>
              <CriticalityBadge criticality={service.criticality} />
            </dd>
          </div>
          <div className={styles.fact}>
            <dt>{t("inventory.field.owner")}</dt>
            <dd>
              {owner === undefined ? (
                <EntityLink entityId={`user:${service.ownerId}`}>{service.ownerId}</EntityLink>
              ) : (
                <EntityLink entityId={`user:${owner.id}`}>{owner.displayName}</EntityLink>
              )}
            </dd>
          </div>
        </dl>
      )}
    </li>
  );
}

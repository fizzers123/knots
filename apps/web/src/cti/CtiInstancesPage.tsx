import { useQuery } from "@tanstack/react-query";
import { useId } from "react";

import { connectorAccess } from "../connectors/permissions";
import { LoadError, Loading } from "../findings/shared";
import { useT, type Translate } from "../i18n";
import { meQueryOptions } from "../ticket/queries";
import { Chip, PageHeader } from "../ui";
import { ctiInstancesQueryOptions, type CtiCollection, type CtiInstance } from "./api";
import styles from "./Cti.module.css";
import { Time } from "./parts";

const KNOWN_REASONS = new Set([
  "tlp_red_refused",
  "schema",
  "not_read",
  "object_too_large",
  "duplicate",
  "unchanged",
  "contract",
  "oversize",
  "too_deep",
  "transport_schema",
  "not_delivered",
  "unrecoverable",
  "unaccounted",
]);

/**
 * The failure codes the worker writes itself (AN-050); a code of the read (for example a
 * TAXII refusal) shows the generic text. The code is shown as given: zod has checked it.
 */
const KNOWN_FAILURES = new Set([
  "silver_failed",
  "silver_timed_out",
  "silver_write_failed",
  "silver_refused",
  "silver_canary_check_failed",
  "silver_no_notebook",
  "silver_not_running",
  "silver_unrecoverable",
]);

function reasonLabel(reason: string, t: Translate): string {
  return t(`cti.reason.${KNOWN_REASONS.has(reason) ? reason : "other"}`);
}

function failureLabel(code: string, t: Translate): string {
  return t(`cti.readFailure.${KNOWN_FAILURES.has(code) ? code : "other"}`);
}

function LastRun({ collection }: { collection: CtiCollection }) {
  const t = useT();
  if (!collection.directions.includes("read")) {
    return <span className={styles.muted}>{t("cti.instances.publishOnly")}</span>;
  }
  const run = collection.lastRun;
  if (run == null) return <span className={styles.muted}>{t("cti.instances.noRun")}</span>;
  const refused = Object.entries(run.refused ?? {}).sort(([a], [b]) => a.localeCompare(b));
  const failed = run.failed ?? null;
  return (
    <div>
      <Time iso={run.finishedAt} />
      {failed === null ? null : (
        <div role="status">
          <Chip tone="danger">{t("cti.instances.failed")}</Chip>{" "}
          {t("cti.instances.failedBecause", { reason: failureLabel(failed, t), code: failed })}
          <div className={styles.muted}>{t("cti.instances.countedSoFar")}</div>
        </div>
      )}
      <div>
        {t("cti.instances.counts", {
          read: run.read,
          accepted: run.accepted,
          context: run.context ?? 0,
        })}
      </div>
      <div>
        {refused.length === 0
          ? t("cti.instances.noneRefused")
          : t("cti.instances.refused", {
              reasons: refused
                .map(([reason, count]) =>
                  t("cti.instances.reason", { reason: reasonLabel(reason, t), count }),
                )
                .join(", "),
            })}
      </div>
    </div>
  );
}

function Instance({ instance }: { instance: CtiInstance }) {
  const t = useT();
  const titleId = useId();
  const state = instance.stopped ? "stopped" : instance.enabled ? "enabled" : "disabled";
  const collections = instance.collections ?? [];
  const tone = state === "enabled" ? "success" : state === "stopped" ? "danger" : "warning";
  return (
    <section className={styles.view} aria-labelledby={titleId}>
      <div className={styles.itemHead}>
        <h2 id={titleId} className={styles.title}>
          {t("cti.instances.instance", { instanceId: instance.instanceId })}
        </h2>
        <Chip tone={tone}>{t(`cti.instances.${state}`)}</Chip>
      </div>
      <dl className={styles.facts}>
        <dt>{t("cti.instances.writer")}</dt>
        <dd>
          {instance.publishWriter ? t("cti.instances.writer.yes") : t("cti.instances.writer.no")}
        </dd>
      </dl>
      {collections.length === 0 ? (
        <p className={styles.muted}>{t("cti.instances.noCollections")}</p>
      ) : (
        <table className={styles.table}>
          <caption className="visually-hidden">
            {t("cti.instances.collections", { instanceId: instance.instanceId })}
          </caption>
          <thead>
            <tr>
              <th scope="col">{t("cti.instances.column.collection")}</th>
              <th scope="col">{t("cti.instances.column.direction")}</th>
              <th scope="col">{t("cti.instances.column.lastRun")}</th>
            </tr>
          </thead>
          <tbody>
            {collections.map((collection) => (
              <tr key={collection.collectionId}>
                <th scope="row" className={styles.id}>
                  {collection.collectionId}
                </th>
                <td>
                  {collection.directions
                    .map((direction) => t(`cti.instances.direction.${direction}`))
                    .join(", ")}
                  {collection.advisories === true ? (
                    <div className={styles.muted}>{t("cti.instances.advisories")}</div>
                  ) : null}
                </td>
                <td>
                  <LastRun collection={collection} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

/**
 * The connector page of `taxii-cti` (AN-036, ADR 0030 CT1 and CT9): per instance of the
 * `connectors` version in force, whether it runs, whether its publish writer is configured,
 * and its collections with their direction and the last read's counts (read, accepted,
 * refused per reason), also of a read that failed part-way: its code and what it counted
 * before (AN-050). `getCtiInstances`; `connector.read` roles only (platform admins, SOC
 * leads, auditors); everyone else gets an explanation and no request is made. No secret
 * reference, URL or tenant is ever in the answer.
 */
export function CtiInstancesPage() {
  const t = useT();
  const me = useQuery(meQueryOptions);
  const reads = connectorAccess(me.data?.user.roles).read;
  const instances = useQuery({ ...ctiInstancesQueryOptions, enabled: reads });
  const title = t("cti.instances.title");
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[{ label: title }]}
        title={title}
        description={t("cti.instances.intro")}
      />
      {me.isPending ? <Loading /> : null}
      {me.data !== undefined && !reads ? (
        <p role="alert" className={styles.muted}>
          {t("cti.instances.forbidden")}
        </p>
      ) : null}
      {reads && instances.isPending ? <Loading /> : null}
      {reads && instances.isError ? (
        <LoadError
          message={t("cti.instances.loadError")}
          onRetry={() => void instances.refetch()}
        />
      ) : null}
      {instances.data !== undefined && instances.data.length === 0 ? (
        <p className={styles.muted}>{t("cti.instances.none")}</p>
      ) : null}
      {(instances.data ?? []).map((instance) => (
        <Instance key={instance.instanceId} instance={instance} />
      ))}
    </div>
  );
}

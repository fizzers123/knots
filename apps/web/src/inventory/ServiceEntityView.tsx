import { useQuery } from "@tanstack/react-query";
import { useId, type ReactNode } from "react";

import { EntityLink, type EntityViewProps, type HeadingLevel } from "../entities";
import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import { mono } from "../styles/classes";
import { Button, Classification } from "../ui";
import { CriticalityBadge, EnvironmentBadge } from "./badges";
import { inventoryIdOf, stringAttribute } from "./format";
import styles from "./Inventory.module.css";
import {
  neighbourhoodQueryOptions,
  serviceQueryOptions,
  type ServiceDetail,
  type ServiceInstance,
} from "./queries";

/**
 * The drawer's view props (`src/entities/views.tsx`): `entityId` is `service:aa-1042` or
 * `service_instance:at-1043`, `attributes` the entity's graph attributes (`serviceId`,
 * `serviceInstanceId`, ...), `headingLevel` the drawer's section level.
 */
export type InventoryEntityViewProps = EntityViewProps;
type ViewHeadingLevel = HeadingLevel;

const TAGS = { 1: "h1", 2: "h2", 3: "h3", 4: "h4", 5: "h5", 6: "h6" } as const;

function Section(props: { level: ViewHeadingLevel; title: string; children: ReactNode }) {
  const titleId = useId();
  const Tag = TAGS[props.level];
  return (
    <section className={styles.viewSection} aria-labelledby={titleId}>
      <Tag id={titleId} className={styles.viewTitle}>
        {props.title}
      </Tag>
      {props.children}
    </section>
  );
}

/** The service the entity belongs to, from its id (service) or its attributes (instance). */
export function serviceIdFor(
  entityId: string,
  kind: string,
  attributes: Readonly<Record<string, unknown>> | undefined,
): string | undefined {
  const own = inventoryIdOf(entityId);
  if (kind === "service") return stringAttribute(attributes, "serviceId") ?? own;
  return stringAttribute(attributes, "serviceId");
}

/**
 * The entity drawer view for a service (AA) and a service instance (AT): service owner,
 * criticality, data classification, business unit, the instances with their environment,
 * and for an instance the hosts that run on it. Rendered inside the drawer, so every
 * EntityLink walks the graph with the drawer's back stack.
 */
export function InventoryEntityView({
  entityId,
  kind,
  attributes,
  headingLevel,
}: InventoryEntityViewProps) {
  const t = useT();
  const serviceId = serviceIdFor(entityId, kind, attributes);
  const instanceId =
    kind === "service_instance"
      ? (stringAttribute(attributes, "serviceInstanceId") ?? inventoryIdOf(entityId))
      : undefined;
  const query = useQuery({
    ...serviceQueryOptions(serviceId ?? ""),
    enabled: serviceId !== undefined,
  });

  let body: ReactNode;
  if (serviceId === undefined) {
    body = <p className={styles.muted}>{t("inventory.view.noService")}</p>;
  } else if (query.isPending) {
    body = (
      <p className={styles.muted} role="status">
        {t("inventory.view.loading")}
      </p>
    );
  } else if (query.isError) {
    const notFound =
      query.error instanceof ApiError && (query.error.status === 404 || query.error.status === 403);
    body = notFound ? (
      <p className={styles.muted}>{t("inventory.view.notFound")}</p>
    ) : (
      <p className={styles.error} role="alert">
        {t("inventory.view.error")}{" "}
        <Button size="small" onClick={() => void query.refetch()}>
          {t("common.retry")}
        </Button>
      </p>
    );
  } else {
    body = <ServiceFacts detail={query.data} instanceId={instanceId} headingLevel={headingLevel} />;
  }

  return (
    <div className={styles.view}>
      <Section
        level={headingLevel}
        title={t(
          kind === "service_instance" ? "inventory.view.instance" : "inventory.view.service",
        )}
      >
        {body}
      </Section>
      {kind === "service_instance" ? (
        <InstanceHosts entityId={entityId} headingLevel={headingLevel} />
      ) : null}
    </div>
  );
}

function ServiceFacts({
  detail,
  instanceId,
  headingLevel,
}: {
  detail: ServiceDetail;
  instanceId: string | undefined;
  headingLevel: ViewHeadingLevel;
}) {
  const t = useT();
  const { service, owner } = detail;
  const instances = detail.instances ?? [];
  const current = instances.find((instance) => instance.id === instanceId);
  return (
    <>
      <dl className={styles.facts}>
        {current === undefined ? null : (
          <div className={styles.fact}>
            <dt>{t("inventory.field.environment")}</dt>
            <dd className={styles.inline}>
              <EnvironmentBadge environment={current.environment} />
              <code className={mono}>{current.id}</code>
            </dd>
          </div>
        )}
        <div className={styles.fact}>
          <dt>{t("inventory.field.service")}</dt>
          <dd>
            {instanceId === undefined ? (
              <>
                <code className={mono}>{service.id}</code> {service.name}
              </>
            ) : (
              <EntityLink entityId={service.entityId}>
                <code className={mono}>{service.id}</code> {service.name}
              </EntityLink>
            )}
          </dd>
        </div>
        <div className={styles.fact}>
          <dt>{t("inventory.field.owner")}</dt>
          <dd>
            <EntityLink entityId={`user:${owner.id}`}>{owner.displayName}</EntityLink>
          </dd>
        </div>
        <div className={styles.fact}>
          <dt>{t("inventory.field.criticality")}</dt>
          <dd>
            <CriticalityBadge criticality={service.criticality} />
          </dd>
        </div>
        <div className={styles.fact}>
          <dt>{t("inventory.field.dataClassification")}</dt>
          <dd>
            <Classification
              value={service.dataClassification}
              label={t(`inventory.classification.${service.dataClassification}`)}
            />
          </dd>
        </div>
        <div className={styles.fact}>
          <dt>{t("inventory.field.businessUnit")}</dt>
          <dd>{service.businessUnit}</dd>
        </div>
        {service.description === undefined || service.description === "" ? null : (
          <div className={styles.fact}>
            <dt>{t("inventory.field.description")}</dt>
            <dd>{service.description}</dd>
          </div>
        )}
      </dl>
      <Instances instances={instances} currentId={instanceId} headingLevel={headingLevel} />
    </>
  );
}

function Instances({
  instances,
  currentId,
  headingLevel,
}: {
  instances: readonly ServiceInstance[];
  currentId: string | undefined;
  headingLevel: ViewHeadingLevel;
}) {
  const t = useT();
  const level = Math.min(headingLevel + 1, 6) as ViewHeadingLevel;
  return (
    <Section level={level} title={t("inventory.view.instances")}>
      {instances.length === 0 ? (
        <p className={styles.muted}>{t("inventory.view.instancesEmpty")}</p>
      ) : (
        <ul className={styles.plainList}>
          {instances.map((instance) => (
            <li key={instance.id} className={styles.inline}>
              <EnvironmentBadge environment={instance.environment} />
              {instance.id === currentId ? (
                <span aria-current="true">
                  <code className={mono}>{instance.id}</code> {instance.name}{" "}
                  <span className={styles.muted}>{t("inventory.view.thisInstance")}</span>
                </span>
              ) : (
                <EntityLink entityId={instance.entityId}>
                  <code className={mono}>{instance.id}</code> {instance.name}
                </EntityLink>
              )}
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

/** Hosts with a `runs_on` edge to the instance (the graph the CMDB sync writes). */
function InstanceHosts({
  entityId,
  headingLevel,
}: {
  entityId: string;
  headingLevel: ViewHeadingLevel;
}) {
  const t = useT();
  const query = useQuery(neighbourhoodQueryOptions(entityId));
  let body: ReactNode;
  if (query.isPending) {
    body = (
      <p className={styles.muted} role="status">
        {t("common.loading")}
      </p>
    );
  } else if (query.isError) {
    body = (
      <p className={styles.error} role="alert">
        {t("inventory.view.hostsError")}{" "}
        <Button size="small" onClick={() => void query.refetch()}>
          {t("common.retry")}
        </Button>
      </p>
    );
  } else {
    const hostIds = new Set(
      query.data.edges
        .filter((edge) => edge.kind === "runs_on" && edge.to === entityId)
        .map((edge) => edge.from),
    );
    const hosts = query.data.entities.filter(
      (entity) => hostIds.has(entity.id) && entity.kind === "device",
    );
    body =
      hosts.length === 0 ? (
        <p className={styles.muted}>{t("inventory.view.hostsEmpty")}</p>
      ) : (
        <ul className={styles.plainList}>
          {hosts.map((host) => (
            <li key={host.id}>
              <EntityLink entityId={host.id}>{host.displayName}</EntityLink>
            </li>
          ))}
        </ul>
      );
  }
  return (
    <Section level={headingLevel} title={t("inventory.view.hosts")}>
      {body}
    </Section>
  );
}

import { useQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import type { ConfigDomainId } from "@vibesoar/contracts-ts";

import { DateTime } from "../findings/shared";
import { useT, type Translate } from "../i18n";
import { Button, DataTable, Window } from "../ui";
import type { ConfigAccess } from "./access";
import {
  impactQueryOptions,
  useComputeImpact,
  type AccessImpact,
  type PermissionRef,
  type PersonImpact,
} from "./api";
import styles from "./Config.module.css";
import { ConfigGate, ConfigPageHeader, ErrorNotice, FullHash, Loading, ReadFailed } from "./parts";
import { parseDomain, parseVersion, versionHref } from "./paths";

export function permissionText(permission: PermissionRef, t: Translate): string {
  if (permission.needToKnow != null) {
    return t("config.permission.needToKnow", { topic: permission.needToKnow });
  }
  const action = permission.action ?? "";
  const scope = permission.scope != null ? t(`config.scope.${permission.scope}`) : "";
  return permission.ticketType != null
    ? t("config.permission.typed", {
        action,
        type: t(`ticket.type.${permission.ticketType}`),
        scope,
      })
    : t("config.permission.action", { action, scope });
}

function roleSet(person: PersonImpact, t: Translate): string {
  return person.roleSet.map((role) => t(`roles.role.${role}`)).join(" + ");
}

function PeopleTable({
  people,
  kind,
}: {
  people: readonly PersonImpact[];
  kind: "gained" | "lost";
}) {
  const t = useT();
  const rows = people.filter((person) => (person[kind] ?? []).length > 0);
  return (
    <DataTable
      label={t(`config.impact.${kind}.caption`, { count: new Set(rows.map((p) => p.userId)).size })}
    >
      <thead>
        <tr>
          <th scope="col">{t("config.impact.person")}</th>
          <th scope="col">{t("config.impact.roleSet")}</th>
          <th scope="col">{t(`config.impact.${kind}`)}</th>
        </tr>
      </thead>
      <tbody>
        {rows.length === 0 ? (
          <tr>
            <td colSpan={3} className={styles.muted}>
              {t(`config.impact.${kind}.none`)}
            </td>
          </tr>
        ) : null}
        {rows.map((person) => (
          <tr key={`${person.userId}-${person.roleSet.join("+")}`}>
            <td>{person.userId}</td>
            <td>{roleSet(person, t)}</td>
            <td>
              <ul className={styles.list}>
                {(person[kind] ?? []).map((permission, index) => (
                  <li key={index}>{permissionText(permission, t)}</li>
                ))}
              </ul>
            </td>
          </tr>
        ))}
      </tbody>
    </DataTable>
  );
}

function ReadChanges({ people }: { people: readonly PersonImpact[] }) {
  const t = useT();
  const rows = people.flatMap((person) =>
    (person.readChanges ?? [])
      .filter((change) => change.before !== change.after)
      .map((change) => ({ person, change })),
  );
  const withCounts = people.some((person) => person.readChanges != null);
  if (!withCounts) return <p className={styles.notice}>{t("config.impact.noReadCounts")}</p>;
  return (
    <DataTable label={t("config.impact.reads.caption")}>
      <thead>
        <tr>
          <th scope="col">{t("config.impact.person")}</th>
          <th scope="col">{t("config.impact.roleSet")}</th>
          <th scope="col">{t("config.impact.ticketType")}</th>
          <th scope="col">{t("config.impact.classification")}</th>
          <th scope="col">{t("config.impact.before")}</th>
          <th scope="col">{t("config.impact.after")}</th>
        </tr>
      </thead>
      <tbody>
        {rows.length === 0 ? (
          <tr>
            <td colSpan={6} className={styles.muted}>
              {t("config.impact.reads.none")}
            </td>
          </tr>
        ) : null}
        {rows.map(({ person, change }) => (
          <tr
            key={`${person.userId}-${person.roleSet.join("+")}-${change.ticketType}-${change.classification}`}
          >
            <td>{person.userId}</td>
            <td>{roleSet(person, t)}</td>
            <td>{t(`ticket.type.${change.ticketType}`)}</td>
            <td>{t(`ticket.classification.${change.classification}`)}</td>
            <td>{change.before}</td>
            <td>{change.after}</td>
          </tr>
        ))}
      </tbody>
    </DataTable>
  );
}

export function ImpactSummary({ impact }: { impact: AccessImpact }) {
  const t = useT();
  return (
    <dl className={styles.facts}>
      <dt>{t("config.impact.against")}</dt>
      <dd>{t("config.version.short", { version: impact.againstVersion })}</dd>
      <dt>{t("config.impact.gaining")}</dt>
      <dd>{impact.totals.peopleGaining}</dd>
      <dt>{t("config.impact.losing")}</dt>
      <dd>{impact.totals.peopleLosing}</dd>
      {impact.totals.largestReadChange != null ? (
        <>
          <dt>{t("config.impact.largestReadChange")}</dt>
          <dd>{impact.totals.largestReadChange}</dd>
        </>
      ) : null}
      <dt>{t("config.impact.directorySynced")}</dt>
      <dd>
        <DateTime iso={impact.directorySyncedAt} />
      </dd>
      <dt>{t("config.impact.computed")}</dt>
      <dd>
        <DateTime iso={impact.computedAt} />
      </dd>
      <dt>{t("config.impact.hash")}</dt>
      <dd>
        <FullHash value={impact.reportSha256} />
      </dd>
    </dl>
  );
}

type ShadowCoverage = NonNullable<AccessImpact["shadowCoverage"]>;

const COVERAGE_KINDS: ReadonlySet<string> = new Set([
  "notebook",
  "legacy_flow",
  "action_script",
  "playbook",
  "detection_rule",
]);
const COVERAGE_REASONS: ReadonlySet<string> = new Set(["notebook_chain_unknown"]);

function coverageKind(kind: string, t: Translate): string {
  return COVERAGE_KINDS.has(kind)
    ? t(`config.impact.coverage.kind.${kind}`)
    : t("config.impact.coverage.kind.other", { kind });
}

function coverageReason(reason: string, t: Translate): string {
  return COVERAGE_REASONS.has(reason)
    ? t(`config.impact.coverage.reason.${reason}`)
    : t("config.impact.coverage.reason.other", { reason });
}

/** AN-074: what a ``lint`` shadow report read, which the owner and the promoter confirm
 * with the report's hash: the PROD items per kind, each kind not covered with its reason,
 * and the content set's digest (shortened; the full value on hover). */
export function ShadowCoverageTable({ coverage }: { coverage: ShadowCoverage }) {
  const t = useT();
  const kinds = coverage.kinds ?? [];
  const missing = kinds.reduce((sum, kind) => sum + (kind.notCovered ?? 0), 0);
  return (
    <>
      <p className={missing > 0 ? styles.notice : styles.muted}>
        {missing > 0
          ? t("config.impact.coverage.gaps", { count: missing })
          : t("config.impact.coverage.complete")}
      </p>
      <DataTable label={t("config.impact.coverage.caption")}>
        <thead>
          <tr>
            <th scope="col">{t("config.impact.coverage.kind")}</th>
            <th scope="col">{t("config.impact.coverage.read")}</th>
            <th scope="col">{t("config.impact.coverage.notCovered")}</th>
            <th scope="col">{t("config.impact.coverage.why")}</th>
          </tr>
        </thead>
        <tbody>
          {kinds.map((kind) => (
            <tr key={kind.kind}>
              <td>{coverageKind(kind.kind, t)}</td>
              <td>{kind.read}</td>
              <td>{kind.notCovered ?? 0}</td>
              <td>{kind.reason != null ? coverageReason(kind.reason, t) : t("config.none")}</td>
            </tr>
          ))}
        </tbody>
      </DataTable>
      <dl className={styles.facts}>
        <dt>{t("config.impact.coverage.digest")}</dt>
        <dd>
          <code className={styles.mono} title={coverage.contentDigest}>
            {coverage.contentDigest.slice(0, 12)}
          </code>
        </dd>
      </dl>
    </>
  );
}

function Impact({
  domain,
  number,
  access,
}: {
  domain: ConfigDomainId;
  number: number;
  access: Exclude<ConfigAccess, "none">;
}) {
  const t = useT();
  const impact = useQuery(impactQueryOptions(domain, number));
  const compute = useComputeImpact();
  return (
    <>
      {access === "manage" ? (
        <div className={styles.toolbar}>
          <Button
            disabled={compute.isPending}
            onClick={() => compute.mutate({ domain, version: number })}
          >
            {compute.isPending ? t("config.impact.computing") : t("config.impact.compute")}
          </Button>
        </div>
      ) : null}
      {compute.isError ? <ErrorNotice error={compute.error} /> : null}
      {impact.isPending ? <Loading /> : null}
      {impact.isError ? <ReadFailed error={impact.error} access={access} /> : null}
      {impact.data !== undefined ? (
        <>
          <Window
            id="config-impact.totals"
            title={t("config.impact.summary")}
            icon="summary"
            initiallyActive
          >
            <ImpactSummary impact={impact.data} />
          </Window>
          <Window id="config-impact.gainers" title={t("config.impact.gainers")} icon="key">
            <PeopleTable people={impact.data.people ?? []} kind="gained" />
          </Window>
          <Window id="config-impact.losers" title={t("config.impact.losers")} icon="key">
            <PeopleTable people={impact.data.people ?? []} kind="lost" />
          </Window>
          <Window id="config-impact.reads" title={t("config.impact.reads")} icon="list">
            <ReadChanges people={impact.data.people ?? []} />
          </Window>
          {impact.data.shadowCoverage != null ? (
            <Window id="config-impact.coverage" title={t("config.impact.coverage")} icon="list">
              <ShadowCoverageTable coverage={impact.data.shadowCoverage} />
            </Window>
          ) : null}
        </>
      ) : null}
    </>
  );
}

/**
 * /admin/access-config/$domain/versions/$version/impact: what changes for whom. The totals,
 * the gainers and the losers (user ids and role sets, never names or record values) with
 * the permissions gained or lost, and the change in readable work items by type and
 * classification. A platform admin reads the report without the read counts (ADR 0017).
 * The report's hash is what the owner approval and the promotion confirm. Workstation look
 * (RD-025): a page header with the breadcrumb of the sidebar, each part a window.
 */
export function ImpactPage() {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const domain = parseDomain(params.domain);
  const number = parseVersion(params.version);
  return (
    <div className={styles.page}>
      {domain !== undefined && number !== undefined ? (
        <ConfigPageHeader
          trail={[
            { label: t(`config.domain.${domain}`) },
            {
              label: t("config.crumb.version", { version: number }),
              href: versionHref(domain, number),
            },
            { label: t("config.nav.impact") },
          ]}
          title={t("config.impact.title", { version: number })}
          description={<p>{t("config.impact.intro")}</p>}
        />
      ) : (
        <ConfigPageHeader trail={[]} title={t("config.page.title")} />
      )}
      <ConfigGate>
        {(access) =>
          domain !== undefined && number !== undefined ? (
            <Impact domain={domain} number={number} access={access} />
          ) : (
            <p role="alert" className={styles.notice}>
              {t("config.error.notFound")}
            </p>
          )
        }
      </ConfigGate>
    </div>
  );
}

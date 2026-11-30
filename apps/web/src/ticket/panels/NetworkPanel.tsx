import { useT } from "../../i18n";
import { visuallyHidden } from "../../styles/classes";
import { Badge, DateTime, EntityLink, TicketLink } from "../format";
import { bool, num, rec, records, scalar, str, strings, type JsonRecord } from "../json";
import styles from "../TicketPage.module.css";
import { Card, Chips, DataTable, Empty, Facts, Mono, SubHeading } from "./kit";

interface Flow {
  ruleId: string;
  policyId: string;
  from: string;
  to: string;
  services: readonly string[];
  action: string | undefined;
  /** Sessions of the ticket's devices that this rule carried. */
  sessions: number;
  orphaned: boolean;
}

/** One diagram edge per rule and zone pair, taken from the rules on the device's paths. */
export function zoneFlows(data: JsonRecord): Flow[] {
  const paths = records(data.paths);
  return records(data.rules).flatMap((rule) => {
    const ruleId = str(rule.entityId) ?? "";
    const sessions = paths
      .filter((path) => str(path.ruleId) === ruleId)
      .reduce((sum, path) => sum + (num(path.sessions) ?? 0), 0);
    const from = strings(rule.srcZones);
    const to = strings(rule.dstZones);
    return from.flatMap((src) =>
      to.map((dst) => ({
        ruleId,
        policyId: scalar(rule.policyId) ?? "",
        from: src,
        to: dst,
        services: strings(rule.services),
        action: str(rule.action),
        sessions,
        orphaned: bool(rule.orphaned) === true,
      })),
    );
  });
}

/** Each flow as a sentence for screen readers; the drawing repeats it, so it is hidden from them. */
function ZoneDiagram({ data }: { data: JsonRecord }) {
  const t = useT();
  const flows = zoneFlows(data);
  const hosts = records(data.nac);
  if (flows.length === 0 && hosts.length === 0) return null;
  return (
    <figure className={styles.zoneDiagram} aria-labelledby="zone-diagram-caption">
      <figcaption id="zone-diagram-caption" className={styles.subHeading}>
        {t("ticket.network.diagram")}
      </figcaption>
      {hosts.length === 0 ? null : (
        <ul className={styles.zoneHosts}>
          {hosts.map((host, i) => {
            const zone = str(host.zoneId);
            return (
              <li key={str(host.deviceId) ?? i} className={styles.zoneHost}>
                <EntityLink entityId={str(host.deviceId) ?? ""}>
                  {str(rec(host.host).hostName) ?? str(host.deviceId)}
                </EntityLink>{" "}
                {t("ticket.network.inZone")}{" "}
                {zone === undefined ? (
                  t("ticket.value.unknown")
                ) : (
                  <EntityLink entityId={zone}>{zone.replace(/^zone:/, "")}</EntityLink>
                )}
                {bool(host.quarantined) === true ? (
                  <>
                    {" "}
                    <Badge tone="warning">{t("ticket.network.quarantined")}</Badge>
                  </>
                ) : null}
              </li>
            );
          })}
        </ul>
      )}
      <ol className={styles.flows}>
        {flows.map((flow) => (
          <li
            key={`${flow.ruleId}-${flow.from}-${flow.to}`}
            className={styles.flow}
            data-action={flow.action}
            data-used={flow.sessions > 0 ? "true" : "false"}
          >
            <span className={visuallyHidden}>
              {t("ticket.network.flowSummary", {
                from: flow.from,
                to: flow.to,
                rule: flow.policyId,
                services: flow.services.join(", "),
                action: flow.action ?? "",
              })}
              {flow.sessions > 0
                ? ` ${t("ticket.network.sessions", { count: flow.sessions })}.`
                : ""}
              {flow.orphaned ? ` ${t("ticket.network.orphaned")}.` : ""}
            </span>
            <span className={styles.zone} aria-hidden="true">
              {flow.from}
            </span>
            <span className={styles.flowEdge} aria-hidden="true">
              <span className={styles.flowLabel}>
                {t("ticket.network.ruleNumber", { number: flow.policyId })}
                {flow.services.length > 0 ? ` · ${flow.services.join(", ")}` : ""}
                {flow.action === undefined ? "" : ` · ${flow.action}`}
              </span>
              {flow.sessions > 0 ? (
                <span className={styles.flowSessions}>
                  {t("ticket.network.sessions", { count: flow.sessions })}
                </span>
              ) : null}
              {flow.orphaned ? <Badge tone="danger">{t("ticket.network.orphaned")}</Badge> : null}
            </span>
            <span className={styles.zone} aria-hidden="true">
              {flow.to}
            </span>
          </li>
        ))}
      </ol>
    </figure>
  );
}

function Provenance({ rule }: { rule: JsonRecord }) {
  const t = useT();
  const provenance = rec(rule.provenance);
  const request = str(rec(rule.provenanceLink).requestTicketId);
  return (
    <div className={styles.provenance}>
      <SubHeading>{t("ticket.provenance.title")}</SubHeading>
      {request === undefined ? (
        <p className={styles.warningText}>{t("ticket.provenance.orphaned")}</p>
      ) : null}
      <Facts
        facts={[
          {
            term: "ticket.provenance.request",
            value: request === undefined ? undefined : <TicketLink ticketId={request} />,
          },
          {
            term: "ticket.provenance.businessOwner",
            value:
              str(provenance.businessOwnerId) === undefined ? undefined : (
                <EntityLink entityId={`user:${str(provenance.businessOwnerId) ?? ""}`}>
                  {str(provenance.businessOwnerId)}
                </EntityLink>
              ),
          },
          {
            term: "ticket.provenance.technicalOwner",
            value: str(provenance.technicalOwnerGroupId),
          },
          { term: "ticket.provenance.reason", value: str(provenance.reason) },
          {
            term: "ticket.provenance.approvals",
            value:
              records(provenance.approvals).length === 0
                ? undefined
                : records(provenance.approvals)
                    .map((a) => [str(a.approverId), str(a.decision)].filter(Boolean).join(": "))
                    .join(", "),
          },
          {
            term: "ticket.provenance.nextReview",
            value:
              str(provenance.nextReviewAt) === undefined ? undefined : (
                <DateTime value={str(provenance.nextReviewAt)} />
              ),
          },
        ]}
      />
    </div>
  );
}

/**
 * Network: where the device sits (NAC), a zone diagram of the firewall rules on its
 * paths, and each rule with its provenance (the request ticket that created it).
 *
 * The paths table's rule column shows the rule's display name ("Rule #61
 * Srv-Payments-Test-to-Internet"): the section's rules are in the entity graph (BD-006), so
 * the link opens the rule. The indicator traffic table shows who talked to the ticket's IP
 * indicators, e.g. the proxy to the C2 (rule #40). Its rule is linked when it is one of this
 * section's rules (the device's own paths): those are in the entity graph. A relay's rule
 * (the proxy's #40) may not be, so it stays text instead of a link that leads nowhere.
 */
export function NetworkPanel({ data }: { data: JsonRecord }) {
  const t = useT();
  const rules = records(data.rules);
  const ruleByPolicy = new Map(
    rules.flatMap((rule) => {
      const policyId = scalar(rule.policyId);
      const ruleId = str(rule.entityId);
      return policyId === undefined || ruleId === undefined ? [] : [[policyId, ruleId] as const];
    }),
  );
  return (
    <>
      <ZoneDiagram data={data} />

      <DataTable
        caption="ticket.network.paths"
        rows={records(data.paths)}
        rowKey={(row, i) => `${str(row.dstIp) ?? ""}-${scalar(row.dstPort) ?? ""}-${i}`}
        columns={[
          {
            header: "ticket.col.device",
            cell: (row) => <EntityLink entityId={str(row.deviceId) ?? ""} />,
          },
          {
            header: "ticket.col.destination",
            cell: (row) => (
              <Mono>
                {str(row.dstIp)}
                {scalar(row.dstPort) === undefined ? "" : `:${scalar(row.dstPort) ?? ""}`}
              </Mono>
            ),
          },
          { header: "ticket.col.app", cell: (row) => str(row.app) },
          { header: "ticket.col.action", cell: (row) => str(row.action) },
          { header: "ticket.col.sessions", cell: (row) => scalar(row.sessions) },
          {
            header: "ticket.col.rule",
            cell: (row) =>
              str(row.ruleId) === undefined ? null : (
                <EntityLink entityId={str(row.ruleId) ?? ""} />
              ),
          },
        ]}
      />

      <DataTable
        caption="ticket.network.indicatorTraffic"
        rows={records(data.indicatorTraffic)}
        rowKey={(row, i) => `${str(row.srcIp) ?? ""}-${str(row.dstIp) ?? ""}-${i}`}
        columns={[
          {
            header: "ticket.col.source",
            cell: (row) =>
              str(row.srcDeviceId) === undefined ? (
                <Mono>{str(row.srcIp)}</Mono>
              ) : (
                <EntityLink entityId={str(row.srcDeviceId) ?? ""} />
              ),
          },
          {
            header: "ticket.col.destination",
            cell: (row) => (
              <EntityLink entityId={str(row.indicatorId) ?? `ip:${str(row.dstIp) ?? ""}`}>
                <Mono>
                  {str(row.dstIp)}
                  {scalar(row.dstPort) === undefined ? "" : `:${scalar(row.dstPort) ?? ""}`}
                </Mono>
              </EntityLink>
            ),
          },
          { header: "ticket.col.app", cell: (row) => str(row.app) },
          { header: "ticket.col.action", cell: (row) => str(row.action) },
          { header: "ticket.col.sessions", cell: (row) => scalar(row.sessions) },
          {
            header: "ticket.col.rule",
            cell: (row) => {
              const policyId = scalar(row.policyId);
              if (policyId === undefined) return null;
              const label = t("ticket.network.ruleNumber", { number: policyId });
              const ruleId = ruleByPolicy.get(policyId);
              return ruleId === undefined ? (
                label
              ) : (
                <EntityLink entityId={ruleId}>{label}</EntityLink>
              );
            },
          },
        ]}
      />

      <h3 className={styles.panelHeading}>{t("ticket.network.rules")}</h3>
      {rules.length === 0 ? <Empty text={t("ticket.network.noRules")} /> : null}
      {rules.map((rule, i) => {
        const ruleId = str(rule.entityId) ?? `rule-${i}`;
        return (
          <Card
            key={ruleId}
            level={4}
            title={
              <EntityLink entityId={ruleId}>
                {t("ticket.network.ruleNumber", { number: scalar(rule.policyId) ?? "" })}{" "}
                {str(rule.name)}
              </EntityLink>
            }
          >
            <Facts
              facts={[
                { term: "ticket.network.firewall", value: str(rule.firewall) },
                {
                  term: "ticket.network.zones",
                  value: `${strings(rule.srcZones).join(", ")} → ${strings(rule.dstZones).join(", ")}`,
                },
                { term: "ticket.network.sources", value: <Chips items={strings(rule.sources)} /> },
                {
                  term: "ticket.network.destinations",
                  value: <Chips items={strings(rule.destinations)} />,
                },
                {
                  term: "ticket.network.services",
                  value: <Chips items={strings(rule.services)} />,
                },
                { term: "ticket.col.action", value: str(rule.action) },
                { term: "ticket.network.hits", value: scalar(rule.hitCount) },
                {
                  term: "ticket.network.lastHit",
                  value:
                    str(rule.lastHit) === undefined ? undefined : (
                      <DateTime value={str(rule.lastHit)} />
                    ),
                },
                { term: "ticket.network.comment", value: str(rule.comments) },
              ]}
            />
            <Provenance rule={rule} />
          </Card>
        );
      })}
    </>
  );
}

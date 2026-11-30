import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useId, type ReactNode } from "react";

import { CriticalityBadge, EnvironmentBadge, ticketServicesQueryOptions } from "../inventory";
import { useT } from "../i18n";
import { routePaths } from "../shell/paths";
import { visuallyHidden } from "../styles/classes";
import { Window } from "../ui";
import { Badge, CidPlaceholder, EntityLink, severityTone } from "./format";
import { bool, num, rec, records, str, type JsonRecord } from "./json";
import { effectiveStatus, type EffectiveStatus } from "./SectionFrame";
import { readable } from "./readable";
import styles from "./TicketPage.module.css";
import type { ConnectorStatus, ContextSection, SectionKind, Ticket } from "./types";

export interface SummaryStripProps {
  ticket: Ticket;
  sections: readonly ContextSection[] | undefined;
  connectors: readonly ConnectorStatus[] | undefined;
  onOpenTab: (kind: SectionKind) => void;
  /**
   * The work item page shows the strip as the "Summary" window (`ticket.summary`); the
   * side peek keeps the plain section with a visually hidden heading.
   */
  asWindow?: boolean;
}

interface FactProps {
  term: string;
  tab: SectionKind;
  status: EffectiveStatus;
  onOpenTab: (kind: SectionKind) => void;
  /** The value; undefined drops an `ok` fact (nothing to say). */
  children: ReactNode;
}

function Fact({ term, tab, status, onOpenTab, children }: FactProps) {
  const t = useT();
  if (status === "ok" && children === undefined) return null;
  return (
    <div className={styles.summaryFact} data-status={status}>
      <dt>
        <button type="button" className={styles.summaryTerm} onClick={() => onOpenTab(tab)}>
          {term}{" "}
          <span className={visuallyHidden}>
            {t("ticket.summary.openTab", { tab: t(`ticket.tab.${tab}`) })}
          </span>
        </button>
      </dt>
      <dd className={styles.summaryValue}>
        {status === "masked" ? (
          <CidPlaceholder />
        ) : status === "pending" ? (
          <span className={styles.muted}>{t("ticket.summary.pending")}</span>
        ) : status === "unavailable" ? (
          <span className={styles.muted}>{t("ticket.summary.unavailable")}</span>
        ) : (
          <>
            {children}
            {status === "degraded" ? (
              <Badge tone="warning">{t("ticket.section.degradedTitle")}</Badge>
            ) : null}
          </>
        )}
      </dd>
    </div>
  );
}

function shortHost(device: JsonRecord): string {
  const dns = str(rec(device.machine).computerDnsName);
  if (dns !== undefined) return (dns.split(".")[0] ?? dns).toUpperCase();
  const id = str(device.deviceId) ?? "";
  return id.replace(/^device:/, "").toUpperCase();
}

/**
 * The summary strip of a case, above the tabs: one row of facts built from the context
 * (`getTicketContext`) and the inventory (`getTicketServices`, shared cache with the
 * "Affected hosts" panel). Each term opens its tab; entity values open the entity drawer.
 * A degraded, pending, unavailable or CID-masked section changes only its own fact
 * (NFR-07, NFR-12); an inventory outage only drops the inventory details.
 *
 * The facts, in order: the device (isolated or not, environment, service, owner and tier);
 * the user (who, and the identity provider's risk); the C2 (the address the malware
 * reached, and the firewall rule that allowed it); the mail (how big the campaign is and
 * how many mails are still in mailboxes); the sandbox verdict; the vulnerability
 * (exploitable yes or no).
 */
export function SummaryStrip({
  ticket,
  sections,
  connectors,
  onOpenTab,
  asWindow = false,
}: SummaryStripProps) {
  const t = useT();
  const services = useQuery(ticketServicesQueryOptions(ticket.id));
  const headingId = useId();
  if (sections === undefined || sections.length === 0) return null;
  const section = (kind: SectionKind) => sections.find((s) => s.kind === kind);
  const statusOf = (kind: SectionKind) => {
    const found = section(kind);
    return found === undefined ? undefined : effectiveStatus(found, connectors);
  };
  const dataOf = (kind: SectionKind) => rec(section(kind)?.data);
  const common = { onOpenTab };
  const facts: ReactNode[] = [];

  const endpointStatus = statusOf("endpoint");
  if (endpointStatus !== undefined) {
    const devices = records(dataOf("endpoint").devices);
    const device = devices[0];
    const deviceId = str(device?.deviceId);
    const host = services.data?.hosts?.find((h) => h.hostEntityId === deviceId);
    facts.push(
      <Fact
        key="device"
        term={t("ticket.summary.device")}
        tab="endpoint"
        status={endpointStatus}
        {...common}
      >
        {device === undefined || deviceId === undefined ? undefined : (
          <>
            <EntityLink entityId={deviceId}>{shortHost(device)}</EntityLink>
            {bool(device.isolated) === true ? (
              <Badge tone="success">{t("ticket.endpoint.isolated")}</Badge>
            ) : bool(device.isolated) === false ? (
              <Badge tone="danger">{t("ticket.endpoint.notIsolated")}</Badge>
            ) : null}
            {host?.serviceInstance == null ? null : (
              <EnvironmentBadge environment={host.serviceInstance.environment} />
            )}
            {host?.service == null ? null : (
              <>
                <EntityLink entityId={host.service.entityId}>{host.service.name}</EntityLink>
                <CriticalityBadge criticality={host.service.criticality} />
              </>
            )}
            {host?.owner == null ? null : (
              <span>{t("ticket.summary.owner", { name: host.owner.displayName })}</span>
            )}
            {devices.length > 1 ? (
              <span className={styles.muted}>
                {t("ticket.summary.more", { count: devices.length - 1 })}
              </span>
            ) : null}
          </>
        )}
      </Fact>,
    );
  }

  const identityStatus = statusOf("identity_risk");
  if (identityStatus !== undefined) {
    const users = records(dataOf("identity_risk").users);
    const top = users[0];
    const userId = str(top?.userId);
    const name = str(rec(top?.user).displayName) ?? userId?.replace(/^user:/, "");
    const risk = str(top?.riskLevel) ?? str(dataOf("identity_risk").riskLevel);
    facts.push(
      <Fact
        key="user"
        term={t("ticket.summary.user")}
        tab="identity_risk"
        status={identityStatus}
        {...common}
      >
        {userId === undefined || name === undefined ? undefined : (
          <>
            <EntityLink entityId={userId}>{name}</EntityLink>
            {risk === undefined ? null : (
              <Badge tone={severityTone(risk)}>
                {t("ticket.summary.risk", { level: readable(t, "riskLevel", risk) })}
              </Badge>
            )}
          </>
        )}
      </Fact>,
    );
  }

  const sandboxReports = records(dataOf("sandbox").reports).filter(
    (r) => str(rec(r.report).verdict) === "malicious",
  );
  const c2FromSandbox = sandboxReports
    .flatMap((r) => records(rec(rec(r.report).network).connections))
    .map((c) => str(c.ip))
    .find((ip) => ip !== undefined);
  const indicatorTraffic = records(dataOf("network").indicatorTraffic);
  const c2 = c2FromSandbox ?? str(indicatorTraffic[0]?.dstIp);
  const networkStatus = statusOf("network");
  const c2Tab: SectionKind = networkStatus === undefined ? "sandbox" : "network";
  const c2Status = networkStatus ?? statusOf("sandbox");
  if (c2Status !== undefined && (c2 !== undefined || c2Status !== "ok")) {
    const flow = indicatorTraffic.find((row) => str(row.dstIp) === c2);
    const policyId = num(flow?.policyId);
    const rules = records(dataOf("network").rules);
    const rule = rules.find((r) => num(r.policyId) === policyId);
    const orphaned = rules.filter((r) => bool(r.orphaned) === true).length;
    facts.push(
      <Fact key="c2" term={t("ticket.summary.c2")} tab={c2Tab} status={c2Status} {...common}>
        {c2 === undefined ? undefined : (
          <>
            <EntityLink entityId={`ip:${c2}`}>{c2}</EntityLink>
            {policyId === undefined ? null : (
              <span>
                {t("ticket.summary.allowedBy")}{" "}
                <Link
                  to={routePaths.rule}
                  params={{ ruleNumber: String(policyId) }}
                  className={styles.entityLink}
                >
                  {t("ticket.network.ruleNumber", { number: policyId })}
                </Link>
              </span>
            )}
            {rule !== undefined && bool(rule.orphaned) === true ? (
              <Badge tone="warning">{t("ticket.network.orphaned")}</Badge>
            ) : null}
            {orphaned > 0 && (rule === undefined || bool(rule.orphaned) !== true) ? (
              <Badge tone="warning">{t("ticket.summary.orphanedRules", { count: orphaned })}</Badge>
            ) : null}
          </>
        )}
      </Fact>,
    );
  }

  const emailStatus = statusOf("email");
  if (emailStatus !== undefined) {
    const campaign = records(dataOf("email").campaign);
    const messages = records(dataOf("email").messages);
    const size = campaign.length > 0 ? campaign.length : messages.length;
    const inMailboxes = campaign.filter(
      (m) => str(m.latestDeliveryLocation) === "Inbox" || str(m.deliveryAction) === "Delivered",
    ).length;
    facts.push(
      <Fact key="mail" term={t("ticket.summary.mail")} tab="email" status={emailStatus} {...common}>
        {size === 0 ? undefined : (
          <>
            <span>{t("ticket.summary.campaign", { count: size })}</span>
            {inMailboxes > 0 ? (
              <Badge tone="warning">
                {t("ticket.summary.inMailboxes", { count: inMailboxes })}
              </Badge>
            ) : null}
          </>
        )}
      </Fact>,
    );
  }

  const sandboxStatus = statusOf("sandbox");
  if (sandboxStatus !== undefined) {
    const verdict = str(dataOf("sandbox").verdict);
    const threat = str(rec(sandboxReports[0]?.report).threatName);
    facts.push(
      <Fact
        key="sandbox"
        term={t("ticket.summary.sandbox")}
        tab="sandbox"
        status={sandboxStatus}
        {...common}
      >
        {verdict === undefined ? undefined : (
          <>
            <Badge tone={severityTone(verdict)}>{readable(t, "verdict", verdict)}</Badge>
            {threat === undefined ? null : threat}
          </>
        )}
      </Fact>,
    );
  }

  const vulnStatus = statusOf("vulnerabilities");
  if (vulnStatus !== undefined) {
    const exploitable = num(dataOf("vulnerabilities").exploitable);
    facts.push(
      <Fact
        key="vulnerability"
        term={t("ticket.summary.exploitable")}
        tab="vulnerabilities"
        status={vulnStatus}
        {...common}
      >
        {exploitable === undefined ? undefined : exploitable > 0 ? (
          <Badge tone="danger">{t("ticket.summary.exploitableYes", { count: exploitable })}</Badge>
        ) : (
          <Badge tone="success">{t("ticket.summary.exploitableNo")}</Badge>
        )}
      </Fact>,
    );
  }

  if (facts.length === 0) return null;
  if (asWindow) {
    return (
      <Window id="ticket.summary" title={t("ticket.summary.title")} icon="summary" flush>
        <dl className={`${styles.summaryFacts} ${styles.summaryCells}`}>{facts}</dl>
      </Window>
    );
  }
  return (
    <section className={styles.summary} aria-labelledby={headingId}>
      <h2 id={headingId} className={visuallyHidden}>
        {t("ticket.summary.title")}
      </h2>
      <dl className={styles.summaryFacts}>{facts}</dl>
    </section>
  );
}

import { useT } from "../../i18n";
import { Badge, DateTime, EntityLink, severityTone } from "../format";
import { bool, num, rec, records, scalar, str, strings, type JsonRecord } from "../json";
import styles from "../TicketPage.module.css";
import { Card, DataTable, Empty, NotFound } from "./kit";

/**
 * Vulnerabilities (scanner): severity summary, exploitable count and findings per device.
 */
const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

export function VulnerabilitiesPanel({ data }: { data: JsonRecord }) {
  const t = useT();
  const summary = rec(data.summary);
  const devices = records(data.devices);
  const exploitable = num(data.exploitable);
  return (
    <>
      <ul className={styles.stats} aria-label={t("ticket.vulnerabilities.summary")}>
        {SEVERITIES.map((severity) => (
          <li key={severity} className={styles.stat}>
            <span className={styles.statValue}>{num(summary[severity]) ?? 0}</span>
            <span className={styles.statLabel}>
              {t(`ticket.vulnerabilities.severity.${severity}`)}
            </span>
          </li>
        ))}
        {exploitable === undefined ? null : (
          <li className={styles.stat} data-tone={exploitable > 0 ? "danger" : undefined}>
            <span className={styles.statValue}>{exploitable}</span>
            <span className={styles.statLabel}>{t("ticket.vulnerabilities.exploitable")}</span>
          </li>
        )}
      </ul>
      {devices.length === 0 ? <Empty text={t("ticket.vulnerabilities.none")} /> : null}
      {devices.map((device, index) => {
        const deviceId = str(device.deviceId) ?? `device-${index}`;
        return (
          <Card key={deviceId} title={<EntityLink entityId={deviceId} />}>
            {records(device.findings).length === 0 ? (
              <Empty text={t("ticket.vulnerabilities.noFindings")} />
            ) : null}
            <DataTable
              caption="ticket.vulnerabilities.findings"
              rows={records(device.findings)}
              rowKey={(row, i) => `${scalar(row.pluginId) ?? ""}-${i}`}
              columns={[
                {
                  header: "ticket.col.finding",
                  cell: (row) => {
                    const id = str(row.entityId);
                    const name = str(row.pluginName) ?? scalar(row.pluginId) ?? "";
                    return id === undefined ? name : <EntityLink entityId={id}>{name}</EntityLink>;
                  },
                },
                { header: "ticket.col.cve", cell: (row) => strings(row.cve).join(", ") },
                {
                  header: "ticket.col.severity",
                  cell: (row) => (
                    <Badge tone={severityTone(str(row.severity))}>{str(row.severity)}</Badge>
                  ),
                },
                { header: "ticket.col.vpr", cell: (row) => scalar(row.vpr) },
                {
                  header: "ticket.col.exploit",
                  cell: (row) =>
                    bool(row.exploitAvailable) === true ? (
                      <Badge tone="danger">{t("ticket.vulnerabilities.exploitAvailable")}</Badge>
                    ) : null,
                },
                {
                  header: "ticket.col.version",
                  cell: (row) =>
                    [str(row.installedVersion), str(row.fixedVersion)]
                      .filter((v) => v !== undefined)
                      .join(" → "),
                },
                {
                  header: "ticket.col.lastFound",
                  cell: (row) => <DateTime value={str(row.lastFound)} />,
                },
              ]}
            />
          </Card>
        );
      })}
      <NotFound ids={strings(data.notFound)} render={(id) => <EntityLink entityId={id} />} />
    </>
  );
}

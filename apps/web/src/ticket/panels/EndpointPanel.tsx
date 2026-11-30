import { useT } from "../../i18n";
import { Badge, DateTime, EntityLink, severityTone } from "../format";
import { bool, rec, records, scalar, str, strings, type JsonRecord } from "../json";
import { Card, Chips, DataTable, Empty, Facts, NotFound, PlainList, SubHeading } from "./kit";

/**
 * Endpoint (EDR): devices with isolation, risk, alerts, machine actions and timeline.
 */
export function EndpointPanel({ data }: { data: JsonRecord }) {
  const t = useT();
  const devices = records(data.devices);
  return (
    <>
      {devices.length === 0 ? <Empty text={t("ticket.endpoint.none")} /> : null}
      {devices.map((device, index) => {
        const id = str(device.deviceId) ?? `device-${index}`;
        const machine = rec(device.machine);
        const isolated = bool(device.isolated);
        const loggedOn = records(machine.loggedOnUsers).flatMap((u) => str(u.accountName) ?? []);
        return (
          <Card
            key={id}
            title={<EntityLink entityId={id}>{str(machine.computerDnsName) ?? id}</EntityLink>}
          >
            <Facts
              facts={[
                {
                  term: "ticket.endpoint.isolation",
                  value:
                    isolated === undefined ? undefined : (
                      <Badge tone={isolated ? "success" : "warning"}>
                        {t(isolated ? "ticket.endpoint.isolated" : "ticket.endpoint.notIsolated")}
                      </Badge>
                    ),
                },
                {
                  term: "ticket.endpoint.risk",
                  value:
                    scalar(device.riskScore) === undefined ? undefined : (
                      <Badge tone={severityTone(scalar(device.riskScore))}>
                        {scalar(device.riskScore)}
                      </Badge>
                    ),
                },
                {
                  term: "ticket.endpoint.os",
                  value: [str(machine.osPlatform), str(machine.osVersion)]
                    .filter((v) => v !== undefined)
                    .join(" "),
                },
                { term: "ticket.endpoint.lastIp", value: str(machine.lastIpAddress) },
                { term: "ticket.endpoint.group", value: str(machine.rbacGroupName) },
                {
                  term: "ticket.endpoint.loggedOn",
                  value:
                    loggedOn.length === 0
                      ? undefined
                      : loggedOn.map((login, i) => (
                          <span key={login}>
                            {i > 0 ? ", " : null}
                            <EntityLink entityId={`user:${login}`}>{login}</EntityLink>
                          </span>
                        )),
                },
              ]}
            />

            <SubHeading>{t("ticket.endpoint.alerts")}</SubHeading>
            {records(device.alerts).length === 0 ? (
              <Empty text={t("ticket.endpoint.noAlerts")} />
            ) : (
              <PlainList>
                {records(device.alerts).map((alert, i) => (
                  <li key={str(alert.id) ?? i}>
                    <Badge tone={severityTone(str(alert.severity))}>
                      {str(alert.severity) ?? t("ticket.value.unknown")}
                    </Badge>{" "}
                    <strong>{str(alert.title) ?? str(alert.id)}</strong>{" "}
                    <DateTime value={str(alert.alertCreationTime)} />
                    <Chips items={strings(alert.mitreTechniques)} />
                  </li>
                ))}
              </PlainList>
            )}

            <DataTable
              caption="ticket.endpoint.machineActions"
              rows={records(device.machineActions)}
              rowKey={(row, i) => str(row.id) ?? String(i)}
              columns={[
                { header: "ticket.col.type", cell: (row) => str(row.type) },
                { header: "ticket.col.status", cell: (row) => str(row.status) },
                { header: "ticket.col.requestor", cell: (row) => str(row.requestor) },
                {
                  header: "ticket.col.time",
                  cell: (row) => <DateTime value={str(row.creationDateTimeUtc)} />,
                },
              ]}
            />

            <DataTable
              caption="ticket.endpoint.timeline"
              rows={records(device.timeline)}
              rowKey={(row, i) => `${str(row.timestamp) ?? ""}-${i}`}
              columns={[
                {
                  header: "ticket.col.time",
                  cell: (row) => <DateTime value={str(row.timestamp)} />,
                },
                { header: "ticket.col.event", cell: (row) => str(row.actionType) },
                {
                  header: "ticket.col.detail",
                  cell: (row) =>
                    str(row.fileName) ??
                    str(row.remoteUrl) ??
                    str(row.remoteIp) ??
                    str(row.initiatingProcessFileName),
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

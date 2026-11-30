import { useT } from "../../i18n";
import { Badge, DateTime, EntityLink, severityTone } from "../format";
import { rec, records, scalar, str, strings, type JsonRecord } from "../json";
import { Card, Chips, DataTable, Empty, Facts, Mono, NotFound, PlainList, SubHeading } from "./kit";

/**
 * Sandbox: the worst verdict and one report per analysed file.
 */
export function SandboxPanel({ data }: { data: JsonRecord }) {
  const t = useT();
  const reports = records(data.reports);
  const verdict = str(data.verdict);
  return (
    <>
      <Facts
        facts={[
          {
            term: "ticket.sandbox.verdict",
            value:
              verdict === undefined ? undefined : (
                <Badge tone={severityTone(verdict)}>{verdict}</Badge>
              ),
          },
        ]}
      />
      {reports.length === 0 ? <Empty text={t("ticket.sandbox.none")} /> : null}
      {reports.map((entry, index) => {
        const report = rec(entry.report);
        const main = rec(report.mainObject);
        const fileId = str(entry.fileId) ?? `file-${index}`;
        const network = rec(report.network);
        return (
          <Card
            key={fileId}
            title={
              <EntityLink entityId={fileId}>
                {str(main.filename) ?? str(entry.sha256) ?? fileId}
              </EntityLink>
            }
          >
            <Facts
              facts={[
                {
                  term: "ticket.sandbox.verdict",
                  value:
                    str(report.verdict) === undefined ? undefined : (
                      <Badge tone={severityTone(str(report.verdict))}>{str(report.verdict)}</Badge>
                    ),
                },
                { term: "ticket.sandbox.score", value: scalar(report.score) },
                { term: "ticket.sandbox.threat", value: str(report.threatName) },
                { term: "ticket.sandbox.environment", value: str(report.environment) },
                {
                  term: "ticket.sandbox.completed",
                  value:
                    str(report.completedAt) === undefined ? undefined : (
                      <DateTime value={str(report.completedAt)} />
                    ),
                },
                {
                  term: "ticket.sandbox.sha256",
                  value:
                    str(entry.sha256) === undefined ? undefined : <Mono>{str(entry.sha256)}</Mono>,
                },
                { term: "ticket.sandbox.tags", value: <Chips items={strings(report.tags)} /> },
              ]}
            />
            <DataTable
              caption="ticket.sandbox.mitre"
              rows={records(report.mitre)}
              rowKey={(row, i) => str(row.id) ?? String(i)}
              columns={[
                { header: "ticket.col.id", cell: (row) => <Mono>{str(row.id)}</Mono> },
                { header: "ticket.col.name", cell: (row) => str(row.name) },
              ]}
            />
            {records(report.droppedFiles).length === 0 ? null : (
              <>
                <SubHeading>{t("ticket.sandbox.dropped")}</SubHeading>
                <PlainList>
                  {records(report.droppedFiles).map((file, i) => {
                    const sha = str(file.sha256);
                    const name = str(file.filename) ?? sha ?? String(i);
                    return (
                      <li key={sha ?? i}>
                        {sha === undefined ? (
                          name
                        ) : (
                          <EntityLink entityId={`file:${sha}`}>{name}</EntityLink>
                        )}
                      </li>
                    );
                  })}
                </PlainList>
              </>
            )}
            {records(network.connections).length + records(network.dns).length === 0 ? null : (
              <>
                <SubHeading>{t("ticket.sandbox.network")}</SubHeading>
                <PlainList>
                  {records(network.dns).map((dns, i) => {
                    const domain = str(dns.domain) ?? "";
                    return (
                      <li key={`dns-${domain}-${i}`}>
                        <EntityLink entityId={`domain:${domain}`}>{domain}</EntityLink>
                        {str(dns.ip) === undefined ? null : (
                          <>
                            {" "}
                            → <Mono>{str(dns.ip)}</Mono>
                          </>
                        )}
                      </li>
                    );
                  })}
                  {records(network.connections).map((connection, i) => {
                    const ip = str(connection.ip) ?? "";
                    return (
                      <li key={`conn-${ip}-${i}`}>
                        <EntityLink entityId={`ip:${ip}`}>{ip}</EntityLink>
                        {scalar(connection.port) === undefined ? null : (
                          <Mono>:{scalar(connection.port)}</Mono>
                        )}
                        {str(connection.protocol) === undefined ? null : (
                          <> ({str(connection.protocol)})</>
                        )}
                      </li>
                    );
                  })}
                </PlainList>
              </>
            )}
          </Card>
        );
      })}
      <NotFound ids={strings(data.notAnalysed)} render={(sha) => <Mono>{sha}</Mono>} />
    </>
  );
}

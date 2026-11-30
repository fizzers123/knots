import { useT } from "../../i18n";
import { Badge, DateTime, EntityLink, severityTone } from "../format";
import { rec, records, scalar, str, strings, type JsonRecord } from "../json";
import { readable } from "../readable";
import { Card, DataTable, Empty, Facts, Mono, NotFound } from "./kit";

/**
 * Identity and risk (IdP): highest risk level, per user risk state and sign-ins.
 */
function optional(value: string | undefined, format: (value: string) => string) {
  return value === undefined ? undefined : format(value);
}

export function IdentityPanel({ data }: { data: JsonRecord }) {
  const t = useT();
  const users = records(data.users);
  const highest = str(data.riskLevel);
  return (
    <>
      <Facts
        facts={[
          {
            term: "ticket.identity.highestRisk",
            value:
              highest === undefined ? undefined : (
                <Badge tone={severityTone(highest)}>{highest}</Badge>
              ),
          },
        ]}
      />
      {users.length === 0 ? <Empty text={t("ticket.identity.none")} /> : null}
      {users.map((entry, index) => {
        const userId = str(entry.userId) ?? `user-${index}`;
        const user = rec(entry.user);
        const risk = rec(entry.risk);
        return (
          <Card
            key={userId}
            title={<EntityLink entityId={userId}>{str(user.displayName) ?? userId}</EntityLink>}
          >
            <Facts
              facts={[
                {
                  term: "ticket.identity.upn",
                  value:
                    str(user.userPrincipalName) === undefined
                      ? undefined
                      : (str(user.userPrincipalName) ?? ""),
                },
                { term: "ticket.identity.department", value: str(user.department) },
                {
                  term: "ticket.identity.riskLevel",
                  value:
                    str(entry.riskLevel) === undefined ? undefined : (
                      <Badge tone={severityTone(str(entry.riskLevel))}>
                        {str(entry.riskLevel)}
                      </Badge>
                    ),
                },
                {
                  term: "ticket.identity.riskState",
                  value: optional(str(entry.riskState), (v) => readable(t, "riskState", v)),
                },
                {
                  term: "ticket.identity.riskDetail",
                  value: optional(str(risk.riskDetail), (v) => readable(t, "riskDetail", v)),
                },
                { term: "ticket.identity.riskySignIns", value: scalar(entry.riskySignIns) },
                {
                  term: "ticket.identity.sessionsValidFrom",
                  value:
                    str(user.signInSessionsValidFromDateTime) === undefined ? undefined : (
                      <DateTime value={str(user.signInSessionsValidFromDateTime)} />
                    ),
                },
              ]}
            />
            <DataTable
              caption="ticket.identity.signIns"
              rows={records(entry.signIns)}
              rowKey={(row, i) => str(row.id) ?? String(i)}
              columns={[
                {
                  header: "ticket.col.time",
                  cell: (row) => <DateTime value={str(row.createdDateTime)} />,
                },
                { header: "ticket.col.app", cell: (row) => str(row.appDisplayName) },
                { header: "ticket.col.ip", cell: (row) => <Mono>{str(row.ipAddress)}</Mono> },
                { header: "ticket.col.location", cell: (row) => str(rec(row.location).city) },
                {
                  header: "ticket.col.result",
                  cell: (row) =>
                    t(
                      scalar(rec(row.status).errorCode) === "0"
                        ? "ticket.identity.success"
                        : "ticket.identity.failure",
                    ),
                },
                {
                  header: "ticket.col.risk",
                  cell: (row) => {
                    const level = str(row.riskLevelDuringSignIn);
                    return level === undefined ? null : (
                      <Badge tone={severityTone(level)}>{level}</Badge>
                    );
                  },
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

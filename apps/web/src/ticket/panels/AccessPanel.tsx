import { useT } from "../../i18n";
import { Badge, EntityLink, TicketLink } from "../format";
import { bool, rec, records, scalar, str, strings, type JsonRecord } from "../json";
import { Card, DataTable, Empty, Facts, NotFound } from "./kit";

/**
 * Access (directory): the users' accounts, group memberships and the resources they
 * reach, each with the request ticket that granted it (provenance) or an orphan flag.
 */
function Grant({ requestId }: { requestId: string | undefined }) {
  const t = useT();
  return requestId === undefined ? (
    <Badge tone="danger">{t("ticket.access.orphaned")}</Badge>
  ) : (
    <TicketLink ticketId={requestId} />
  );
}

export function AccessPanel({ data }: { data: JsonRecord }) {
  const t = useT();
  const users = records(data.users);
  return (
    <>
      {users.length === 0 ? <Empty text={t("ticket.access.none")} /> : null}
      {users.map((entry, index) => {
        const userId = str(entry.userId) ?? `user-${index}`;
        const account = rec(entry.account);
        const enabled = bool(account.enabled);
        return (
          <Card
            key={userId}
            title={<EntityLink entityId={userId}>{str(account.displayName) ?? userId}</EntityLink>}
          >
            <Facts
              facts={[
                { term: "ticket.identity.department", value: str(account.department) },
                { term: "ticket.access.title", value: str(account.title) },
                {
                  term: "ticket.access.account",
                  value:
                    enabled === undefined ? undefined : (
                      <Badge tone={enabled ? "success" : "warning"}>
                        {t(enabled ? "ticket.access.enabled" : "ticket.access.disabled")}
                      </Badge>
                    ),
                },
                {
                  term: "ticket.access.mustChangePassword",
                  value:
                    bool(account.mustChangePasswordAtNextLogon) === true
                      ? t("ticket.value.yes")
                      : undefined,
                },
              ]}
            />
            <DataTable
              caption="ticket.access.groups"
              rows={records(entry.groups)}
              rowKey={(row, i) => str(row.groupId) ?? String(i)}
              columns={[
                {
                  header: "ticket.col.group",
                  cell: (row) => (
                    <EntityLink entityId={str(row.groupId) ?? ""}>
                      {str(row.groupName) ?? str(row.groupId)}
                    </EntityLink>
                  ),
                },
                {
                  header: "ticket.col.grantedBy",
                  cell: (row) => <Grant requestId={str(rec(row.provenanceLink).requestTicketId)} />,
                },
              ]}
            />
            <DataTable
              caption="ticket.access.resources"
              rows={records(entry.resources)}
              rowKey={(row, i) => `${str(row.resourceId) ?? ""}-${str(row.viaGroupId) ?? ""}-${i}`}
              columns={[
                {
                  header: "ticket.col.resource",
                  cell: (row) => (
                    <EntityLink entityId={str(row.resourceId) ?? ""}>
                      {str(row.name) ?? str(row.resourceId)}
                    </EntityLink>
                  ),
                },
                {
                  header: "ticket.col.rights",
                  cell: (row) => scalar(row.rights) ?? strings(row.rights).join(", "),
                },
                {
                  header: "ticket.col.via",
                  cell: (row) =>
                    str(row.viaGroupId) === undefined ? null : (
                      <EntityLink entityId={str(row.viaGroupId) ?? ""} />
                    ),
                },
                {
                  header: "ticket.col.grantedBy",
                  cell: (row) => <Grant requestId={str(rec(row.provenanceLink).requestTicketId)} />,
                },
                {
                  header: "ticket.col.dataOwner",
                  cell: (row) =>
                    str(row.dataOwnerId) === undefined ? null : (
                      <EntityLink entityId={`user:${str(row.dataOwnerId) ?? ""}`}>
                        {str(row.dataOwnerId)}
                      </EntityLink>
                    ),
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

import { useT } from "../../i18n";
import { Badge, DateTime, EntityLink } from "../format";
import { bool, rec, records, scalar, str, strings, type JsonRecord } from "../json";
import { Card, DataTable, Empty, Facts, NotFound, PlainList, SubHeading } from "./kit";

/**
 * Email security: the ticket's mails and the campaign from the same sender.
 */
export function EmailPanel({ data }: { data: JsonRecord }) {
  const t = useT();
  const messages = records(data.messages);
  return (
    <>
      {messages.length === 0 ? <Empty text={t("ticket.email.none")} /> : null}
      {messages.map((entry, index) => {
        const mailId = str(entry.mailId) ?? `mail-${index}`;
        const message = rec(entry.message);
        const auth = rec(message.authentication);
        const attachments = records(message.attachments);
        return (
          <Card
            key={mailId}
            title={<EntityLink entityId={mailId}>{str(message.subject) ?? mailId}</EntityLink>}
          >
            <Facts
              facts={[
                {
                  term: "ticket.email.sender",
                  value:
                    str(message.senderFromAddress) === undefined
                      ? undefined
                      : (str(message.senderFromAddress) ?? ""),
                },
                {
                  term: "ticket.email.recipient",
                  value:
                    str(message.recipientEmailAddress) === undefined
                      ? undefined
                      : (str(message.recipientEmailAddress) ?? ""),
                },
                {
                  term: "ticket.email.received",
                  value:
                    str(message.receivedDateTime) === undefined ? undefined : (
                      <DateTime value={str(message.receivedDateTime)} />
                    ),
                },
                { term: "ticket.email.delivery", value: str(message.deliveryAction) },
                {
                  term: "ticket.email.location",
                  value:
                    str(message.latestDeliveryLocation) ?? str(message.originalDeliveryLocation),
                },
                {
                  term: "ticket.email.authentication",
                  value:
                    Object.keys(auth).length === 0
                      ? undefined
                      : Object.entries(auth)
                          .map(([name, result]) => `${name.toUpperCase()} ${scalar(result) ?? ""}`)
                          .join(", "),
                },
              ]}
            />
            {attachments.length === 0 ? null : (
              <>
                <SubHeading>{t("ticket.email.attachments")}</SubHeading>
                <PlainList>
                  {attachments.map((attachment, i) => {
                    const sha = str(attachment.sha256);
                    const name = str(attachment.fileName) ?? sha ?? String(i);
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
          </Card>
        );
      })}

      <DataTable
        caption="ticket.email.campaign"
        rows={records(data.campaign)}
        rowKey={(row, i) => `${str(row.mailId) ?? ""}-${i}`}
        columns={[
          {
            header: "ticket.email.recipient",
            cell: (row) => str(row.recipient) ?? "",
          },
          {
            header: "ticket.email.subject",
            cell: (row) => str(row.subject) ?? "",
          },
          {
            header: "ticket.email.received",
            cell: (row) => <DateTime value={str(row.receivedDateTime)} />,
          },
          { header: "ticket.email.location", cell: (row) => str(row.latestDeliveryLocation) },
          {
            header: "ticket.email.onTicket",
            cell: (row) =>
              bool(row.onThisTicket) === true ? (
                <Badge tone="info">{t("ticket.email.thisTicket")}</Badge>
              ) : null,
          },
        ]}
      />
      <NotFound ids={strings(data.notFound)} />
    </>
  );
}

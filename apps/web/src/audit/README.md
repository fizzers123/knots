# Audit trail for auditors (`src/audit/`, UX WP4)

The hash-chained audit log (NFR-06, VS-012) as auditors read it: on every work item and on
its own page. Read only. Every call is itself audited by the server as a read of the audit
log (`vibesoar_api.audit.routes`), so the UI says "your searches are recorded too".

| Where                                                                              | Who       | Operations                                                                                         |
| ---------------------------------------------------------------------------------- | --------- | -------------------------------------------------------------------------------------------------- |
| `/audit` (`AUDIT_PATH`, the auditors' menu entry links here)                       | `auditor` | `verifyAuditChain`, `searchAuditRecords`, `listUsers` (names), export links (`exportAuditRecords`) |
| Ticket slot `main.afterContext` (`audit.trail`, order 10: after the activity feed) | `auditor` | `searchAuditRecords` with `resource=ticket:<id>`, `listUsers`                                      |

Every other role gets "Only auditors read the audit trail." on `/audit` and no section on
the work item, and **no audit request is made** (tested). The server decides anyway: `403`
for everyone but `auditor`, and the denial is audited.

## `/audit`

A page header "Compliance › Audit trail" (`src/ui`, RD-023), then three windows: **Hash
chain** (`audit.chain`) and **Filter** (`audit.filter`) side by side from 64 rem, and
**Records** (`audit.records`). Windows fold and open over the page; none hides, and nothing
on the page edits the log. The window title names the chain status, so the page reads
"Hash chain … Intact" as `e2e/tests/09-audit.spec.ts` expects. The records are a kit
`DataTable` (it scrolls sideways instead of cutting the last column off, one card per
record below 40 rem); the column order stays as the e2e reads it (resource is the fifth).
On a work item the section is the window "Audit trail" (`ticket.audit-trail`).

- **Hash chain:** the badge from `GET /audit/verify`: "Intact, n records checked, up to
  record #h" or "Broken: first broken link at record #s: <reason>" (`seq_gap`,
  `prev_hash_mismatch`, `hash_mismatch`, `malformed`). The check walks the whole chain on
  the server, so it is cached for five minutes; "Check again" refetches.
- **Filters** (kept in the URL, so a search can be bookmarked or linked from a work item):
  `?actor=` (user ID, with the directory's people as suggestions), `?action=` (exact),
  `?resource=` (exact, or a prefix ending in `*`, sent as `resourcePrefix`), `?outcome=`,
  `?from=` and `?to=` (Zurich days, inclusive, sent as `since` and `until` instants). A
  reversed range or a filter the contract's query schema rejects is never sent.
- **Records:** newest first, 50 per page, "Show older records" follows `nextCursor`.
  Columns: seq, time (Europe/Zurich, to the second, with the zone), person ("R. Keller
  (rkeller)", the ID when the directory does not know it, "System" without an actor),
  action, resource (a work item resource links to the work item), outcome, details.
- **Export:** JSON lines and syslog download links for the chain segment that holds the
  shown records (`fromSeq` = lowest, `toSeq` = highest seq shown), same origin, so the
  browser sends the session. The segment is contiguous so it can be verified offline with
  `vs-audit`; at most 10,000 records per file (the API's limit).

## Client data stays masked (NFR-07)

The audit writer already drops keys that may carry client data or secrets before chaining
(`vibesoar_audit.scrub`). `format.ts` masks again (`•••`, with "masked" for screen
readers): the writer's key rules, any `cid…`/`…Cid` key, and values that look like an IBAN
or an AHV number under any key. The writer's own note of removed keys (`droppedKeys`,
`droppedKeyPaths`) names paths only and is shown as is. Values are text, never HTML, and cut
at 300 characters.

## Files and tests

`api.ts` (queries, export URL), `format.ts` (Zurich time and days, masking, ticket
resources), `search.ts` (URL filters), `parts.tsx` (table, chain status, access check),
`AuditPage.tsx`, `ticketSlots.tsx`, `routes.tsx`, `paths.ts`, `messages.ts` (`audit.*`),
`Audit.module.css` (tokens only).

Tests against MSW: `audit.test.tsx` (slot for auditors only and no request for other roles,
names and Zurich time, masking, error in its own section; the page's chain states, filters
in the URL and the sent query, reversed range, paging, export links, no access) and
`a11y.test.tsx` (both themes).

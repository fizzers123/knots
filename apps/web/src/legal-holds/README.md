# Legal hold pages (`src/legal-holds/`, AN-025)

> **Decision support, not legal advice.** Legal orders and releases a hold; KNOTS records it and makes its own delete paths obey it. External holds (a mailbox, a OneDrive, a device image) are done in the product and confirmed here (ADR 0029 Q8 A).

The web side of [ADR 0029](../../../../docs/adr/0029-insider-risk-cases.md) IR7 on the API of `vibesoar_api.legal_holds` (AN-024).

| Part                              | Where                                                           | Discovered through       | Operations                                                                                                                          |
| --------------------------------- | --------------------------------------------------------------- | ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------- |
| The hold panel                    | any held work item, slot `main.afterContext`, order -40 (first) | `ticketSlots.tsx`        | `listLegalHolds` (by work item, Legal and the auditor only)                                                                         |
| The hold panel of an insider case | the case page (`src/insider/`)                                  | `CaseHolds` (`index.ts`) | the same                                                                                                                            |
| The holds page                    | `/legal-holds`                                                  | `routes.tsx`             | `listLegalHolds`, `orderLegalHold`, `addLegalHoldTask`, `confirmLegalHoldTask`, `requestLegalHoldRelease`, `decideLegalHoldRelease` |

## Who sees what

- **Every reader of a held work item** sees the banner from `Ticket.legalHolds` (an insider case: `InsiderCase.legalHoldIds`): "Under legal hold", the hold's id, since when, and whether a release waits. Never Legal's reference or reason, and no hold is read for them (`listLegalHolds` is not called: each hold read is an audit record, and they hold no `legal_hold.read`).
- **Legal (`legal_counsel`) and internal audit (`auditor`)** see each hold in full: Legal's reference, the reason, who ordered it and when, the held work items (an insider case links its case page, never the ticket page), what it holds (counts per kind), the external holds and the release. The auditor reads only.
- **Legal reads no work item itself** (IR3), so it works its holds on `/legal-holds`: by status (active and release requested, or released), and orders a hold there by work item ids (at most 50, with their children and links by default).
- Everyone else reads "Only Legal and internal audit see legal holds" on `/legal-holds`, with no call.

## Tasks and the release (four-eyes, NFR-05)

- **External holds:** Legal adds one (product id, what to hold, written with the case's pseudonyms) and confirms it with the product's reference.
- **The release:** Legal asks for it with a reason; a second person decides it ("Release the hold" or "Keep the hold"). The decision is offered to a `legal_counsel` (the demo content's release step) who neither asked for the release nor ordered the hold; the API refuses the others with `release_requester` and `hold_orderer`.
- A release over an insider case answers `503 insider_config_unavailable` while no `insider` version loads: the refusal says so, the hold stays readable.

Every refusal is shown by its code through the catalog (`legal-holds.error.<reason>`), never by the API's text. Every value of a hold is rendered as plain text.

## Strings and tests

All strings are in `messages.ts` (`legal-holds.*`). Tests: `holds.test.tsx` (the banner without a hold read, the auditor's read-only card, no panel without a hold, tasks added and confirmed, the release request, the four-eyes decision and who is offered none, refusals by code with the insider outage, ordering a hold and a refused order, the page for the auditor and for everyone else).

## Known gaps

- None of the menu: since AN-041 the sidebar links `/legal-holds` under Compliance for `legal_counsel` and `auditor` (`src/home/menu.ts`, `readsLegalHolds`).

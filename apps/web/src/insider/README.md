# Insider case pages (`src/insider/`, AN-025)

> **Decision support, not legal advice.** A case opens only from a recorded trigger, a person decides every step, and HR and Legal together reveal who it is about (ADR 0029, its reading of ArGV 3 Art. 26 and SECO's guidance, OR Art. 328b, FADP Art. 5 and 22, GDPR Art. 4(5) and 88). The page says so under its title.

The web side of [ADR 0029](../../../../docs/adr/0029-insider-risk-cases.md) on the API of `vibesoar_api.insider_cases` (AN-022). Each part is plugged in by the app's discovery conventions:

| Part                 | Where                                                | Discovered through                                                      | Operations                                                                                                                                                                                                                                                                                                                                                                     |
| -------------------- | ---------------------------------------------------- | ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| The cases (AN-041)   | `/insider-cases`, the menu entry "Insider risk cases" | `routes.tsx`                                                            | `listTicketStubs` (the reader's cases as stubs, by status)                                                                                                                                                                                                                                                                                                                     |
| The case page        | `/insider-cases/$ticketId`                           | `routes.tsx`                                                            | `getInsiderCase`, `getInsiderCaseStub`, `getCaseSubject` (a reveal holder only), `listInsiderCaseActivity`, `addInsiderCaseComment`, `getInsiderCaseEvidence`, `startInsiderCaseInvestigation`, `referInsiderCase`, `closeInsiderCase`, `requestSubjectReveal`, `decideSubjectReveal`, `requestCollection`, `decideCollection`, `requestInsiderExtension`, `extendInsiderCase`, `requestInsiderStartApproval`, `decideInsiderStartApproval` |
| "Open insider case"  | incident pages, slot `main.afterContext`, order -5.5 | `ticketSlots.tsx`                                                       | `listAssignmentGroups`, `listSignals` (the incident's), `openInsiderCase`                                                                                                                                                                                                                                                                                                      |
| The stub rows        | team queue pages, under the work items               | `InsiderStubRows` (`index.ts`), two lines in `src/queues/QueuePage.tsx` | `listTicketStubs` (AN-023)                                                                                                                                                                                                                                                                                                                                                     |
| `/tickets/SEC-ITP-…` | the ticket page sends it to the case page            | `src/ticket/TicketPage.tsx` (contract diff 2)                           | none                                                                                                                                                                                                                                                                                                                                                                           |

The legal hold panel of a case comes from `src/legal-holds/` (`CaseHolds`).

## One closed door

A case is read only through the `insider_cases` routes. Every generic ticket route answers 404 for a case (AN-022), so the page never calls `getTicket`, `listActivity`, `getTicketContext` or the attachment routes, and the ticket page sends an `SEC-ITP-…` id to `/insider-cases/…` before any request. Tests check that none of those requests is made.

## Who sees what (IR3)

- **The case's readers** (the owning team, HR or Legal while named or with a step pending, the auditor) see the case pseudonymised: "Subject A", the trigger (kind, reference, summary), the description, the review date and "Review overdue", the outcome, the legal holds, the requests and the activity. The earlier-case ids are shown to the owning team only (the API gives them to nobody else).
- **The evidence** (files as metadata, signals and enrichment pseudonymised, raw rows as a count) is for the owning team; the API answers 404 to anyone else, and the section is left out. A holder of a running reveal (`reveal` on the case) gets a download link per file (`downloadInsiderCaseFile`, AN-061), labelled with the pseudonymised file name the API sends (the same name as the download's activity entry, never one the subject is known by) and offered only for an image or a document scanned clean; everyone else reads that files are downloaded only under a running reveal. The link is a plain same-site navigation: nothing fetches or caches the bytes, and every download is one audit record and one activity entry on the server. Each reveal shows its use: the files downloaded under it, who and when (`fileReads`), for every reader of the reveal (HR, Legal, the auditor, the team).
- **A SOC reader** whose `getInsiderCase` answers 404 gets `getInsiderCaseStub`: id, state, team, created and review dates under the fixed title "Insider risk case". Everyone else reads "No insider risk case to show you".
- **A named reader of an active reveal** reads the banner "Revealed to you until … by … and …" with what `getCaseSubject` answers (name, user entity, legal entity), and nothing of the subject anywhere else. The identity is fetched only for the banner (each read is one `insider.subject_read` audit record) and never kept after the page (`gcTime: 0`).
- **No alias of the subject in the DOM** for a reader without a reveal: the page renders only what the API returns; the tests search the whole document for the demo subject's login, UPN, mail address, display names and device (AN-022's `SUBJECT_ALIASES`).

The buttons mirror `config/rbac/next` and the floors in code (`model.ts`); the API decides every step anyway:

| Action                                                                 | Offered to                                                                                                                                                             |
| ---------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Start, refer, close; comment; request a reveal, a review, an extension | an `analyst_l2`, `incident_responder` or `soc_lead` of the case's team (the API also checks the topic `insider`); comments and reviews not on a closed or overdue case |
| Decide the HR step of a reveal                                         | `hr_case_officer`, when no step is approved yet                                                                                                                        |
| Decide the Legal step                                                  | `legal_counsel`, after HR's approval                                                                                                                                   |
| Either reveal step                                                     | never the requester, a named reader, the case's opener or the person who decided the first step                                                                        |
| Decide a review or an extension                                        | `legal_counsel`, never its requester                                                                                                                                   |
| Ask Legal to approve a whistleblowing case's start                     | the owning team, while the case is open and no request waits or was approved                                                                                          |
| Decide the start (with a required note)                                | `legal_counsel`, never its requester (also when the requester holds both roles)                                                                                        |
| "Open insider case"                                                    | an investigating role in a team of capability `ueba` (the demo's Insider Risk)                                                                                         |

## The reveal (IR5)

Each request of the case (`InsiderCase.reveals`, contract diff 1) shows its stage: **Requested** (waits for HR), **HR approved, waits for Legal**, **Revealed** (until its end), **Rejected** (one rejection ends it), **Ended** (expired, the case closed, or past its end). The request names the reason (20 to 2000 characters, written with the pseudonym), at most 4 further readers (logins) and 1 to 30 days (14 by default).

## Collections and extensions (IRG6, IR6)

A review of existing logs names its sources, a past window and a reason; a window that reaches into the future is refused before the call (no watching, IRG3). An extension names its days (1 to 90) and a reason, and is offered past the review date too: it is how an overdue case takes evidence again. Legal decides both.

## Legal's approval to start (IR2, AN-044)

A case from a whistleblowing report shows the panel "Legal's approval to start" (`StartApprovals.tsx`): the state (not asked, waits for Legal, approved), each request with its requester, decider, date and Legal's note (pseudonymised by the API). The owning team asks with one button: the request carries no text, the report stays in the whistleblowing system. Legal decides with a one-line note that the form requires before any call. After a rejection the team may ask again; after an approval "Start the investigation" goes through. Refusals by code: `request_pending`, `legal_approval_given`, `legal_approval_not_required`, `case_not_open`, `note_required`, `self_approval`, `not_eligible_approver`, `request_decided`. Tests: `startApprovals.test.tsx`.

## The classification (IR1, AN-054)

The panel "Classification" (`Classification.tsx`) shows where the case's classification came from. A case never raised was "Classified at the opening". Each raise shows its levels and when it happened. A raise by the trigger names the trigger incident. A raise by a person names who, with the note (pseudonymised by the API; the masked message for a reader without clearance). The owning team gets "Raise the classification" (`raiseInsiderCaseClassification`): only levels above the case's own (none for a `cid` case), with a required note checked before any call; the API decides who may (`classification_not_raised`, `classification`). Tests: `classification.test.tsx`.

## "Open insider case" (IR2)

On an incident, the trigger kind is prefilled (`dlp_incident` when a `dlp-gateway` signal saw it, else `security_incident`), the reference is the incident, the subject is one of the user entities of the incident's signals (IRG4), the classification follows the incident (`cid` or `confidential`). The answer links the case page. The panel never lists the incident's cases (IR4: no path from an incident to a case).

## Refusals and outages

Every refusal is shown by its code through the catalog (`insider.error.<reason>`), with "Refused by guardrail IRGn of ADR 0029" when `details.floor` names it and the further codes of `details.reasons`; its message and every other text of the answer are dropped (`InsiderApiError`). A whistleblowing case shows that it stays open until Legal approves (`legal_approval_missing`) and the panel through which the team asks Legal (AN-044).

A configuration outage (`503 insider_config_unavailable`) stops the actions: the refused action says why, and the page shows once "Case actions are not available right now … Reading the case still works." The case, its trigger, activity and evidence keep showing (IR8). Each part loads on its own; a failed activity or evidence read degrades its own section.

## The stub rows (AN-023's shape)

The lists never carry an `insider_case`. `InsiderStubRows` asks `GET /ticket-stubs` (`listTicketStubs`) with the list's own query narrowed to `type=insider_case` and the filters a stub carries (`status`, `state`, `createdFrom`, `createdTo`, sort by `createdAt` or `state`); a view whose type filter leaves out insider cases, or that filters by anything else (priority, team, text, ...), asks for none. The rows are a list ("Insider risk cases") under the work item table, on team queues only (never on a personal queue): id (linked to the case page), "Insider risk case", team, state, created and review dates. A failing stub route shows one line, and the work items above are untouched. The answer is validated with the generated `ListTicketStubsResponse` schema.

## Strings and tests

All strings are in `messages.ts` (`insider.*`). Tests: `casePage.test.tsx` (no alias in the DOM for five reader kinds, the stub, nothing for others, each reveal stage and decision, collections, extensions, the workflow, the evidence without download, refusals by code, the outage), `openCase.test.tsx` (prefilled trigger, subjects from the signals, refusals with their floors, who is offered it), `stubRows.test.tsx` (the row, the narrowed query, no call for other types or filters, the degraded route, an invalid stub refused), `casesPage.test.tsx` (AN-041: the reader's cases as stubs, the status filter as the only query, empty, failing and invalid answers), `model.test.ts`. The e2e flow is `e2e/tests/23-insider.spec.ts` (written against the demo; AN-026 completes it, AN-090 proves it).

## Known gaps

- Since AN-041 HR, Legal and the owning team reach their cases from the sidebar (My work › Insider risk cases, `/insider-cases`, `CasesPage.tsx`): the cases `listTicketStubs` lists for them, as stubs, each linked to its case page. The notification `insider_decision` still carries the case id only, and the web has no notification list yet.
- A reveal holder cannot download a file of the case (the API serves no bytes in this run).

## Masked texts (AN-063)

A text the API masks for a reader not cleared for the case comes with its object's `masked` flag. `PlainText` and `MaskedText` (`parts.tsx`) show the catalog's message (`insider.masked.label`, `insider.masked.reason`, in English and German) from the flag alone; the text is never compared with the API's marker, so a text that reads like the marker but is not flagged shows as text. `readsMasked` and `worksCase` (`model.ts`) read `InsiderCase.masked` only. Tests: `masked.test.tsx`, `model.test.ts`, `classification.test.tsx`.

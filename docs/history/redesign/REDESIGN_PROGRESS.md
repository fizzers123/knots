# KNOTS redesign: progress of the run (started 2026-11-05)

Plan and specification: [REDESIGN_BACKLOG.md](REDESIGN_BACKLOG.md), design [ADR 0020](../../adr/0020-workstation-style-and-topic-navigation.md).

| Issue | Step | Branch | State | Merge | Notes |
|---|---|---|---|---|---|
| RD-001 Team topics as data | R0a | vs-rd001-team-topics | merged | 34a44fa | `Topic` on AssignmentGroup and Queue, migration 0025 with a default-topic trigger for inserts that name none; first merge refused by a GlobalSearch timer flake in `main.test.tsx` (RD-003 fixes it) |
| RD-002 Workstation tokens and fonts | R0a | vs-rd002-tokens | merged | 35ce405 | two palette values adjusted for contrast; found the Node licence report never covered the workspace (fixed in e57bfbf) |
| RD-003 Topic sidebar and top bar | R0b | vs-rd003-topic-sidebar | merged | b7f6e86 | its slot-1 e2e run stopped at live reset step 4 (load on the PC); RD-030's two resets did not repeat it |
| RD-004 Windows and the UI kit | R0b | vs-rd004-ui-kit | merged | c9b5d41 | started right after RD-002 |
| RD-005 Window kit fixes | R2 | vs-rd005-kit-fixes | merged | 5e64f3a | `PageHeader` renders a `div` instead of a second `header`; lookups via `closest("header")` updated |
| RD-010 Command palette | R1 | vs-rd010-palette | merged | 5f9a6c1 | |
| RD-011 Side peek | R1 | vs-rd011-side-peek | merged | b8f1019 | started early, needs only RD-004 |
| RD-012 Home per role | R1 | vs-rd012-home | merged | eaa23e8 | started early, needs only RD-004 |
| RD-013 Keycloak theme | R1 | vs-rd013-keycloak | merged | a4fd216 | |
| RD-020 Queue pages | R2 | | merged | d6908f6 | |
| RD-021 Work item page | R2 | vs-rd021-ticket | merged | f93c947 | |
| RD-022 Approvals inbox | R2 | | merged | fcc4b77 | |
| RD-023 Compliance and audit trail | R2 | | merged | ec13ea2 | |
| RD-024 | R2 | | dropped | | replaced by ADR 0021 (capabilities as notebooks) |
| RD-025 Access configuration | R2 | | merged | cfa294f | first merge refused by a test timing issue; the test now waits |
| RD-026 Staff portal | R2 | | merged | e3416b9 | |
| RD-027 Roles, handovers, tags, create | R2 | | merged | 544d0b0 | |
| RD-028 Panels in the work item | R2 | | merged | 8d89531 | |
| RD-030 End to end | R3 | vs-rd030-e2e | merged | a89ab05 | slot 2: e2e 125/125, demo-play 0 failed (2 blocked by existing rules), demo-showcase passed; new specs 14-sidebar, 15-palette, 16-windows; 05-lists now checks the priority order of every row because background alerts can add critical incidents |
| RD-031 Docs | R3 | | merged | be01370 | |
| NB-003 Kernel measurement | J0 | | merged | 2013af4 | see docs/notebooks/kernel-measurements.md |

## Notes

- 2026-11-05: the user chose style C with 90s window chrome and a solid green title bar, the topic sidebar of the original design, only the real topics, `topic` as a contract field, and the name KNOTS.
- 2026-11-05: ADR 0021 (capabilities as notebooks) accepted; RD-024 dropped, RD-025 keeps only `src/config/`. NB-003 (kernel measurement) runs alongside this run.
- RD-011 hand-overs: RD-021 applies the `SummaryStrip` `useId` diff (duplicate heading id when a case is peeked over a case) and wraps `TicketLink` in `WorkItemLink`; RD-030 changes `01-demo.spec.ts` "3:30 rule #88 drawer": FW-REQ-31402 now opens the peek (assert the peek, "Open the page", then "Back to Rule #88"); RD-031 mentions the peek at demo step 3:30.

- 2026-11-06: every redesign issue is merged (main a89ab05). knots-test runs the redesign, smoke 21/21 direct and 20/20 via the proxy. knots-prod stays on the tag knots-demo-2026-11-06 for the demo.
- Open follow-ups: remove the `position: relative` page-container workarounds in roles, shifts, tags and create; about 55 comments and test titles still say "Admin →"; panels still use old classes from `findings/shared.module.css`; the mockworld connector suite times out under load (passes alone); after a successful mail purge the incident summary still says "2 still in mailboxes" (snapshot or bug, to check).

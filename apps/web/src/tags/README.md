# Tags (`src/tags/`, LV-021, LIVE L12)

Tags label work items across queues. A tag is an ID from the catalog, never free text, so
no client data ends up in a tag (NFR-07). The API is LV-014 (`vibesoar_api.tags`); the
rules are mirrored from `vibesoar_policy.tags` in `model.ts`, and the API decides.

- **System tags** (`testing`, `migrated-history`) are set by KNOTS only. They show a lock
  and never get a remove button, for anybody, not even a platform admin or a SOC lead. So
  nobody can hide a real incident by tagging it `testing`.
- **Team tags** come from the catalog the SOC leads keep. Whoever may update the work item
  (`ticket.update`, the same rule as the workflow controls: `mayWorkTicket`) adds and
  removes them. Each change is one activity entry and one audit record (server side).

| Path | Who | Operations |
|---|---|---|
| `/admin/tags` (`tagRoutePaths.catalog`, in the sidebar's Platform group for SOC leads) | `soc_lead` manages; the other business roles read; platform admins and employees get "no access" and no request | `listTags?includeInactive=true`, `createTag`, `updateTag` |

## Where tags show

| Place | File | What |
|---|---|---|
| Work item header | `TicketTags.tsx` (used by `ticket/TicketHeader.tsx`) | Chips, system tags first; "Remove tag <name>" on team tags; "Add tag" opens a picker (`queues/Disclosure`) with the active team tags the item does not carry, each with its description. No text field. Refusals (`403 system_tag`, `422 tag_unknown`/`tag_inactive`, `409 too_many_tags`, `429`, `403`) are explained from `details.reason`, never the message |
| Work item banner | `TestItemBanner.tsx` | `testing`: a striped "Test item: not a real incident" region above the header, saying what the tag means (no SLA, metric, reporting duty, notification; dry runs only; closed automatically) |
| Lists | `queues/` (tag column, "Tags: any of", "Tags: none of", "Show test items") | See `src/queues/README.md` |
| Catalog page | `CatalogPage.tsx` | Team tags (active first, then retired) with ID, description, status and last change; "Edit" (label, description, colour, active) sends only the changed fields; "New team tag" (ID, label, description, colour). System tags read only |

A retired (inactive) team tag stays on the items that carry it, is shown dashed, can still be
removed and is no longer offered by the picker. The catalog request asks for inactive tags
too, so their labels show. Without the catalog (employees, platform admins, an outage) the
chips show the built-in name of a system tag (`tags.system.*`) or the tag ID.

Colours are the contract's token names (`neutral`, `accent`, `success`, `warning`,
`danger`), drawn on their `-subtle` background (pairs tested in `styles/tokens.test.ts`).
`testing` also has a striped edge, so it is recognised without colour.

## The catalog page in the Workstation look (RD-027)

Page header "Platform › Tag catalog", then windows: "New team tag" (`tags.new`, SOC leads
only), "Team tags" (`tags.team`, note "active first") and "System tags" (`tags.system`).
The tables are the kit's `DataTable` named "Team tags, active first" and "System tags, set
by KNOTS only", so the window regions keep the names "Team tags" and "System tags". Edit is
the kit's small `Button`; the edit dialog is still `flows/Dialog`.

## Files

`model.ts` (types, system tags, `mayReadTags`, `mayManageTags`, `addableTags`,
`filterableTags`, `orderTags`), `api.ts` (`tagsQueryOptions`, `useAddTicketTag`,
`useRemoveTicketTag`, `useCreateTag`, `useUpdateTag`, `tagErrorKey`; every body checked with
the generated zod schema before it is sent), `TagChip.tsx` (`TagChip`, `TagList`,
`tagName`), `TicketTags.tsx`, `TestItemBanner.tsx`, `CatalogPage.tsx`, `routes.tsx`,
`paths.ts`, `messages.ts` (`tags.*`), `Tags.module.css`, `devHandlers.ts`.

A tag change replaces the cached work item with the answer and reloads its activity feed
and every list (`["queues"]`).

## Dev mocks

`devHandlers.ts` (loaded by `src/shell/devMocks.ts` in `vite dev` only) serves the demo
seed's catalog, three tagged work items and the canary item `SEC-INC-48301` tagged
`testing`, which the lists show only with "Show test items". Adding and removing team tags
works; a system tag answers `403 system_tag`.

## Tests

`tags.test.tsx` (header chips, lock, picker contents, add, remove, refusals, controls per
role, the banner, the catalog page per role), `units.test.ts` (rules, system tag IDs read
from the contract, error keys), `a11y.test.tsx` (the LV-021 screens in both themes: the
catalog and its dialog, a test item with tags and the picker open, a list with test items,
the version page's content tests, the canary card and the rollback dialog).

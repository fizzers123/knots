# Menu and home for every role (`src/home/`, KN-021)

The main navigation (`src/shell/Sidebar.tsx`) and the home page at `/` (rendered under the
"Home" heading of `src/shell/pages.tsx`) for every role, including the portal-only
`employee` and the `platform_admin` who sees no business data.

| File                | Contents                                                                                           |
| ------------------- | -------------------------------------------------------------------------------------------------- |
| `policy.ts`         | The part of `RULES` (packages/policy/…/engine.py) the menu needs, per role                         |
| `menu.ts`           | `buildMenu(roles, groupIds, queues)`: the sections and links, a pure function                      |
| `HomeDashboard.tsx` | The home page per role as windows (RD-012): header, "Show hidden windows", the layout              |
| `cards.ts`          | `homeCards(roles)`: which windows a role gets; the window ids                                      |
| `NeedsYouNow.tsx`   | "Needs you now": your decision, SLA breached and at risk of your teams, the handover               |
| `MyQueue.tsx`       | "My queue": the SLA tiles, quick views, the next work items by SLA deadline                        |
| `SideWindows.tsx`   | The hideable side windows: Reporting clocks, Latest handover, Recently opened                      |
| `OtherWindows.tsx`  | Portal start and My requests (employees); Flows waiting, PROD canaries, Sources (pipeline)         |
| `recent.ts`         | "Recently opened": ids of what the person opened in this tab, in memory only                       |
| `stats.ts`          | Due today and SLA at risk from the assigned work items; sources needing attention                  |
| `queries.ts`        | `["me"]`, the assigned and team queues' work items, the latest handover, my requests, source stats |
| `test/world.ts`     | The demo world per demo user (MSW handlers), for the per-user tests and the dev preview            |
| `messages.ts`       | Every string of the menu and the home page (glossary terms)                                        |
| `policy.test.ts`    | Reads engine.py and fails when `policy.ts` or `create/creatable.ts` disagree with it               |
| `menu.test.ts`      | The menu of every user in the realm export, and the sections per role against the policy           |

## Menu sections (`buildMenu`)

These are the sections of `buildMenu`, the input of the sidebar. Since RD-003 nobody sees
them as headings: `groupSidebar` (`src/shell/README.md`, "The topic sidebar") regroups
them into Portal, My work, Compliance, the four topics and Platform. Create moves behind
**New ▾** in the top bar, Involved into My work, Teams into the topics, Automations and
Admin into Platform (Layers as "Pipeline"), and the pipeline pages of auditors from
Compliance into Platform, read only. Access configuration for approvers and auditors sits
under Compliance › Owner review.

**The analyst run's pages (AN-041).** Each is shown only to a reader its API serves, from the
session's roles and teams, mirroring the analyst `rbac` version (`config/rbac/next/`;
`menu.test.ts` reads it and fails when the mirrors disagree): the insider cases
(`/insider-cases`) under My work for `hr_case_officer`, `legal_counsel` and an `analyst_l2`,
`incident_responder` or `soc_lead` of the owning team (`needToKnow.insider`, Insider Risk);
the breach register (`/breaches/register`) under Compliance for `auditor` and an `approver`
of a DPO team (`groupBoundApprovers`, the floor of AN-015 and AN-040: never an approver of
another team); the legal holds (`/legal-holds`) under Compliance for `legal_counsel` and
`auditor`; the CTI sources (`/cti/instances`, `connector.read`) under Admin for SOC leads
and platform admins, under Compliance for auditors (the sidebar puts both in Platform).
Before the analyst version is in PROD the case roles cannot be activated, and the API
answers the others with the closed door each page explains.

Each section is shown only to roles whose policy actions allow it (deny by default; an
unknown role gets nothing). Queue links come from `GET /queues`, which the API filters
with the same policy; roles without `ticket.read` (platform admins) never ask for queues.

| Section     | Links                                                                                                                                                                                                          | Shown for                                                                                                                                                                            |
| ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| My work     | Assigned to me, Approvals (with the approvals queue's count; one entry for the approvals queue and the inbox), Shift handovers, My teams                                                                       | `ticket.read`, `action_run.decide`, `access_session.decide`, `shift_handover.read`; Approvals for deciders and whoever the API lists the approvals queue for (routed steps of staff) |
| Involved    | Involving me, Requested by me, Watching                                                                                                                                                                        | whoever the API lists these queues for (`ticket.read`, `ticket.watch`)                                                                                                               |
| Create      | The types of `create/creatable.ts`                                                                                                                                                                             | roles with `ticket.create`                                                                                                                                                           |
| Teams       | The other teams' queues by capability                                                                                                                                                                          | business roles that read other teams (auditors)                                                                                                                                      |
| Compliance  | Audit trail (`/audit`, auditors only), for auditors Layers, Topology, Access configuration, then Connectors under Bronze and Capabilities under Gold; Control frameworks, Reporting deadlines                  | business roles (not `platform_admin`, not `employee`)                                                                                                                                |
| Automations | Automation rules                                                                                                                                                                                               | `automation.read`, except auditors (they read rules as evidence via the API)                                                                                                         |
| Admin       | Layers, Topology, Access configuration, Tag catalog (SOC leads), then by layer: Bronze (Sources `source_stats.read`, Connectors `connector.read`), Silver (Flows `flow.read`), Gold (Capabilities `flow.read`) | the same, except auditors                                                                                                                                                            |
| Portal      | Report a security issue, Request access, Request a firewall rule, My requests                                                                                                                                  | `portal.create` (`employee`); first in the menu for staff without a business role                                                                                                    |

### The pipeline pages by layer (BD-007)

The pipeline pages are grouped under the literal layer names, so the sidebar says which
layer each page belongs to. A group is a `MenuGroup` with id `layer-bronze`,
`layer-silver` or `layer-gold` and the shared names `layers.layer.*`. The sidebar renders
each group as an `h3` subheading over a list named after it.

| Layer  | Pages               | What the layer is                            |
| ------ | ------------------- | -------------------------------------------- |
| Bronze | Sources, Connectors | the products and what the connectors fetched |
| Silver | Flows               | the flows that normalise, the signals        |
| Gold   | Capabilities        | what people work on and what KNOTS decided   |

Layers (the overview of all three) and Topology come first, outside the groups, with
the settings (Access configuration, Tag catalog). A group appears only when it has a page
for the caller: auditors get Bronze (Connectors) and Gold (Capabilities) in `buildMenu`'s
compliance section, which the sidebar shows under Platform, read only, and no Silver. The grouping changes the order and the headings, never who sees
which page. `menu.test.ts` pins every role's pages to the set from before BD-007, and
`menuLayers.test.tsx` checks the rendered subheadings.

The menu waits for `GET /me` with Suspense: without the caller's roles it cannot know
what to offer. If `GET /me` fails, the navigation shows "The menu could not be loaded."
with a retry, and the rest of the shell stays usable.

## Home page (RD-012: windows)

Home is a page of Workstation windows (`src/ui`, ADR 0020 U1 and U2), as screen 1 of
`docs/design/workstation/mockups.html`. Each window appears only for roles the policy lets
read its data elsewhere in KNOTS (`homeCards` in `cards.ts`; U5, access does not widen),
loads on its own and fails on its own: a `404` (a route not deployed yet) says "This is not
available yet."; other errors offer a retry.

| Window (id)                                | For                                                  | Data                                                                                                                                                                                                                                                                                                                                                                      |
| ------------------------------------------ | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Needs you now (`home.needs-you-now`)       | whoever has a tile below                             | Tiles: **Your decision** (`listApprovalInbox`: approver roles always, staff with `ticket.decide` only while a routed step waits; a masked title is never quoted, the id stands in, AN-083); **SLA breached** and **SLA at risk** of the caller's own team queues (`Queue.slaCounts`, team roles), each linked to the queue filtered by that SLA state; **Handover from …** (`listShiftHandovers(limit 1)`, `shift_handover.create`) |
| My queue (`home.my-queue`)                 | business roles that read work items                  | SLA tiles of the caller's own work items (open, due today, SLA at risk within 60 min), each linked to the queue filtered to match; quick views "Assigned to me" and the caller's own team queues (team roles); the next five by SLA deadline (`sort=slaDueAt`; a title, priority, assignee or SLA its `maskedFields` names shows the placeholder, AN-083); "High+ by SLA" and "SLA breached" open the queue page                                                     |
| Reporting clocks (`home.reporting-clocks`) | business roles (the menu's "Reporting deadlines")    | `listReportingDeadlines` and `listReportingRegimes`: the open deadlines first, then the ones met; at most four; links to the work item and to Reporting deadlines                                                                                                                                                                                                         |
| Latest handover (`home.latest-handover`)   | `shift_handover.create` (SOC)                        | `listShiftHandovers(limit 1)`: team, shift, author, open items, acknowledged                                                                                                                                                                                                                                                                                              |
| Recently opened (`home.recently-opened`)   | business roles that read work items                  | `recent.ts`: the work items (also opened in the side peek, `?peek=`), entities and rules opened in this tab, latest first, at most five; ids only, in memory, nothing fetched                                                                                                                                                                                             |
| Staff portal (`home.portal-start`)         | `portal.create` without a business role (`employee`) | the portal start's own entries and words (`src/portal`: `PORTAL_PATHS`, `portal.home.*`), "Report a phishing mail" first                                                                                                                                                                                                                                                  |
| My requests (`home.my-requests`)           | the same                                             | `listMyRequests(limit 5)` with plain-language states; a masked title is the placeholder (AN-083)                                                                                                                                                                                                                                                                                                                      |
| N versions waiting (`home.flows-waiting`)  | `platform_admin` with a version to promote           | `listFlows`: versions in TEST that another admin wrote and deployed, each linked to its focused "Promote to PROD" (`flows/waiting.tsx`)                                                                                                                                                                                                                                   |
| PROD canaries (`home.canaries`)            | `source_stats.read`, except auditors                 | what is degraded or failing, with "Roll back" (`admin/CanaryHealth.tsx`)                                                                                                                                                                                                                                                                                                  |
| Sources (`home.sources`)                   | `source_stats.read`, except auditors                 | `getSourceStats`: healthy sources, and each source that needs attention by name with its reasons (`admin/attention.tsx`; counts only)                                                                                                                                                                                                                                     |

Per demo user (`perUser.test.tsx` checks each, and that Home asks for nothing the role
cannot read):

| Person     | Windows                                                                                               |
| ---------- | ----------------------------------------------------------------------------------------------------- |
| `avogel`   | Needs you now (SLA of SOC L1, handover), My queue, Reporting clocks, Latest handover, Recently opened |
| `rkeller`  | Needs you now (decision, SLA of his two teams, handover), My queue, the three side windows            |
| `pfrei`    | as `rkeller`, plus PROD canaries and Sources (SOC lead)                                               |
| `msteiner` | Needs you now (decision), My queue, Reporting clocks, Recently opened                                 |
| `auditor1` | My queue, Reporting clocks, Recently opened                                                           |
| `admin1`   | Flows waiting (when a version waits for them), PROD canaries, Sources                                 |
| `jmeier`   | Staff portal, My requests (and Needs you now while a routed step waits)                               |

**Window controls.** Every window can be collapsed (`_`) and opened over the page (`□`).
Only the side windows Reporting clocks, Latest handover and Recently opened can be hidden
(`×`, "Hide … from Home"); hiding work is not an option (U2). With a window hidden, the
header says "1 window hidden" with **Show hidden windows**, which takes focus after a hide.
Collapsed and hidden are remembered by window id only (`knots.window.home.…`, the kit's
`windowState.ts`), inside try/catch; with storage blocked they last for the page.

**Recently opened** records from the first time Home renders in a tab (the recorder attaches
to the app's router and stays attached), so a reload forgets the list. Nothing of it goes to
browser storage (NFR-07), like the palette's recent items (RD-010).

The page has no brand banner and no "choose a queue" text. The greeting names the person
and the date with their teams. People are shown by name (`useDisplayName` from
`src/shell/people.ts`), times in Europe/Zurich (`src/shell/format.ts`).

**Preview per demo user (Vite dev only).** `/src/home/test/preview/index.html?user=<id>&theme=light|dark`
renders the whole app at `/` as that person, with `test/world.ts` answering through MSW.
It is not a route and not in the build; the RD-012 screenshots in `var/screens/RD-012/`
come from it.

## Route paths for the K2 areas

The menu links to these paths from `src/shell/paths.ts`; each owner registers them.

| Path                                                                                  | Owner            |
| ------------------------------------------------------------------------------------- | ---------------- |
| `/create`, `/create/$ticketType`                                                      | KN-021 `create/` |
| `/shift-handovers`                                                                    | KN-026 `shifts/` |
| `/portal`, `/portal/report`, `/portal/access`, `/portal/firewall`, `/portal/requests` | KN-024 `portal/` |
| `/admin/sources`, `/admin/automations`                                                | KN-023 `admin/`  |
| `/admin/flows` (redirects to `/admin/capabilities`, NB-070)                           | KN-025 `src/flows/` |

## Role changes (LV-041)

The menu is a function of the **active** roles (`user.roles`, LV-040), not of what the
identity provider lists. `applySession(queryClient, session)` (in `queries.ts`) is how a
role change reaches it: the answer of `activateRole` or `deactivateRole` replaces the
`["me"]` entry, and `refreshForRoles` invalidates every other query so the queues and the
home cards refetch for the new roles. The top bar's switcher (`src/roles/`) also refetches
`GET /me` when a time box ends, so an expired role leaves the menu without a reload.

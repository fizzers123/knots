# Shell (`src/shell/`)

The layout, top bar, sidebar, global search, route registry and the helpers every feature
shares. The conventions for routes, strings, entity views and tokens are in
`apps/web/README.md`; this file covers the shared helpers added for the UX work (WP3).

## Keyboard shortcuts (`shortcuts.tsx`, `GlobalShortcuts.tsx`)

One registry for the whole app. `ShortcutProvider` (in `Layout`) owns the only keydown
listener; a feature registers its keys while mounted and they appear in the help:

```tsx
const shortcuts = useMemo<Shortcut[]>(
  () => [
    { id: "list-next", keys: ["j"], labelKey: "shell.shortcuts.list.next", group: "list", run },
  ],
  [],
);
useShortcuts(shortcuts);
```

| Keys              | Does                                                                | Registered by                                |
| ----------------- | ------------------------------------------------------------------- | -------------------------------------------- |
| `?`               | Opens the help (also in the user menu)                              | the provider                                 |
| `/`, Ctrl+K       | Opens the command palette (RD-010); without one, focuses the search | `Layout`, `GlobalSearch`                     |
| `g a`             | Assigned to me                                                      | `GlobalShortcuts`                            |
| `g q`             | The caller's own team queue                                         | `GlobalShortcuts`                            |
| `g p`             | Approvals                                                           | `GlobalShortcuts`                            |
| `j`, `k`, Enter   | Next, previous, open in a work item list                            | `queues/WorkItemTable.tsx`                   |
| `1`–`8`, `c`, `a` | Ticket tabs, comment, assign (asks first)                           | `ticket/` (listed while a work item is open) |

Rules:

- Keys are ignored in fields (input, textarea, select, contenteditable), while any dialog
  is open, and with Ctrl, Alt or Meta held.
- Approve, run and state changes are never bound to a key. `assertSafeShortcut` throws for
  an id that names a decision, a run, a resolution or a state.
- A `g` sequence waits 1.5 s for its second key; the provider consumes that key in the
  capture phase, so the ticket page's `a` never fires for `g a`.
- A shortcut is registered only when its destination exists for the caller (same rules as
  the menu); a shortcut without `run` is listed in the help only.

## Shared helpers

| File         | Exports                                                                                      |
| ------------ | -------------------------------------------------------------------------------------------- |
| `format.ts`  | `DISPLAY_TIME_ZONE` (Europe/Zurich), `formatDateTime`, `dateTimeFormat`, `useDateTimeFormat` |
| `people.ts`  | `useDisplayName()`: user ID to name (directory `listUsers`, then `GET /me`, else the ID)     |
| `queries.ts` | `queuesQueryOptions`, `approvalInboxQueryOptions` and `inboxCount` (the approvals count)     |
| `paths.ts`   | Route paths, including `/approvals` (WP2) and `/audit` (WP4)                                 |
| `browse.ts`  | `rememberList`, `browsePosition`: the list a work item was opened from (sessionStorage)      |

`browse.ts` keeps a stored `href` only when `sameOriginPath` accepts it: resolved against
`window.location.origin`, same origin, an ordinary absolute path. `/\evil.example`,
`//evil.example`, `javascript:` and `/%5Cevil.example` are refused (LR-14).

## The topic sidebar (RD-003, ADR 0020 U3)

One sidebar, in the same order for everyone; a group appears only when the person has an
entry in it:

1. **Portal**, first for staff without a business role (open);
2. **My work**: personal queues, Approvals (with the inbox count), the involvement queues,
   Shift handovers, Signals, Suppressions, Insider risk cases (HR, Legal, the owning team;
   AN-041);
3. **Compliance**: Audit trail (auditors), Breach register (auditors and the DPO teams),
   Legal holds (Legal and auditors), "NIS2 measures" (one control framework; "Control
   frameworks" with two or more, from `listControlFrameworks`), Reporting deadlines, and
   "Owner review" › Access configuration for approvers and auditors;
4. the topics **Detection and response**, **Network and firewall**, **Identity**,
   **Exposure**, **Data protection** (the DPO teams) and **HR and Legal** (`hr-er`,
   `legal`, AN-063) with the team queues (`Queue.topic`, headings `shell.topic.<topic>`),
   by capability in contract order, then by name. The topic is the team's data (ADR 0020
   U4), never derived from its capability: HR, Legal, the Service Desk and the DPO teams
   all carry `ticketing`;
5. **Portal**, last and folded, for staff who also have a business role;
6. **Platform**: Capabilities, Pipeline, Topology, CTI sources (`connector.read`, AN-041),
   Access configuration, Automation rules, Tag catalog, without layer sub-headings (ADR 0021 section 8, NB-070: Sources,
   Connectors and Flows merged into Capabilities). Marked "read only" for internal audit,
   like the topics.

| File                | Does                                                                                                                                                                                                                 |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `groupSidebar.ts`   | `groupSidebar(buildMenu(...), { roles, groupIds, frameworks })` → `{ groups, newMenu }`, pure. `PLATFORM_LAYOUT` is the only place that says where a Platform page goes. `currentEntry`, `groupOf`, `sidebarPageIds` |
| `navigation.ts`     | `useNavigation(person)`: the queries (`GET /queues`, the inbox count, the framework list) and the model; `newMenuOf(person)` for New ▾                                                                               |
| `Sidebar.tsx`       | Renders the groups; headings are disclosure buttons                                                                                                                                                                  |
| `sidebarState.ts`   | The folded or open groups the person chose: `knots.sidebar.groups` in `localStorage`, group ids only, inside try/catch                                                                                               |
| `test/demoWorld.ts` | The nine seeded teams with their topics, the people of the backlog's section 2, what `GET /queues` answers per role set                                                                                              |

Rules:

- **Access does not widen (U5).** `buildMenu` (`src/home/menu.ts`) stays the only source
  of what a person may open; `groupSidebar` regroups and relabels. It adds exactly two
  pages the role can already open: Portal › Start (`/portal`) for `portal.create`, and
  "All work item types…" (`/create`) behind New ▾ for `ticket.create`.
  `groupSidebar.test.ts` proves it for every role combination of the realm.
- **A team queue without a topic** breaks the RD-001 contract: in dev (and tests) it
  throws `TopicContractError` (the menu shows its error); in production it lands at the
  end of My work, so it never disappears.
- **Folding.** Every heading is a button with `aria-expanded` and `aria-controls`; a folded
  group shows its work item total and renders no entries. Defaults: My work and
  Compliance open, a topic open when it holds one of the person's own teams, Portal open
  only when it is first, Platform open only when it is the person's whole sidebar.
- **The current page.** The entry whose path is the longest prefix of the URL gets
  `aria-current="page"`; on a work item, the queue of its team (`assignmentGroupId`, read
  from the ticket page's own query, no extra call). The group holding it opens whenever
  the person arrives on a page in it, even if they folded it; folding it again there is
  their choice.

The menu makes no call beyond `GET /me`, `GET /queues`, the approvals inbox count and
`GET /compliance/frameworks`.

To look at the sidebar of any person of section 2 in `vite dev` (MSW), open the app once
with `?as=avogel` (or `rkeller`, `pfrei`, `msteiner`, `auditor1`, `admin1`, `jmeier`;
`?as=` goes back to the fixture person). `devHandlers.ts` answers `GET /me` and
`GET /queues` from `test/demoWorld.ts` for the tab.

## Top bar (RD-003)

The app's own title bar: face colour and bevel, no window controls. Left to right: the
menu button (below 64 rem: the sidebar is a drawer), the green title plate (knot plus
"KNOTS"), the environment badge, the search field, **New ▾**, Working as, and the user
menu (the initials: who is signed in, the theme, keyboard shortcuts, "Sign out").

- **New ▾** (`NewMenu.tsx`) lists `buildMenu`'s create pages, which are exactly
  `creatableTypes(roles)`, then "All work item types…" (`/create`). No button for roles
  that create nothing by hand (employees use the portal).
- **At 390 px** everything stays on the bar: the plate shows the knot, New its +, the
  environment badge gives way; Working as, the user menu and the drawer button stay.
- `useDisclosure()` (`disclosure.ts`) is the panel behaviour of New ▾ and the user menu:
  Escape closes and returns focus, a click or focus outside closes. The panels render
  their content only while open.

### The command palette slot (`palette.tsx`, for RD-010)

A feature fills the slot by exporting `palette` from `src/<feature>/palette.tsx`:

```tsx
import type { PaletteSlotProps } from "../shell/palette";

export function palette({ onClose }: PaletteSlotProps) {
  return <Dialog onClose={onClose}>…</Dialog>;
}
```

The shell discovers it at build time (one at most; `PaletteSlotError` otherwise). With a
palette, the top bar's search field becomes a button "Search or jump to" that opens it,
and Ctrl K / ⌘K opens it from anywhere, as does `/` outside fields and dialogs (no Ctrl, Alt
or Meta); on close, focus returns to where it was. Features
open it with `usePalette().open()`. Without one, Ctrl K focuses the search field, as
before. Tests pass a palette with `renderApp(path, { palette })`. The palette's pages are
the person's sidebar: `useNavigation(person).model` and `sidebarPageIds`.

## Top bar: roles and environment (LV-041)

`TopBar.tsx` mounts `EnvironmentBanner` after the title plate ("DEMO", and "Demo: no MFA" for a
password-only demo sign-in) and `RoleSwitcher` before the user menu ("Working as: SOC L2 ·
6 h left ▾"). Both live in `src/roles/` (see its README); the shell only places them.
Role ids are refused as shortcut ids (`role`, `activat`, `elevat`): no key switches a role.

## Sign-out and the signed-out page (GP-003)

`signOut.ts` POSTs to `/api/v1/auth/logout` with `Accept: application/json`. The API ends
the KNOTS session and Keycloak's single sign-on session on the back channel and answers
`{"redirectTo": "<web>/signed-out?result=ended|sso-open"}`. `logoutTarget` follows only
that page, rebuilt as a same-origin path with a known `result`: never the IdP, another
host or anything else the answer carries. Before the request, `holdLoginRedirect()` stops
a late 401 of the page from racing the signed-out page with a redirect to the sign-in.

`/signed-out` (`SignedOutPage.tsx`) renders without the layout, so it makes no API call,
and `redirectToLogin` never leaves it:

| `result`   | The page says                                                                                                                  |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `ended`    | Signed out of KNOTS; the SSO session has ended too, the next sign-in asks for the password                                     |
| `sso-open` | Signed out of KNOTS; the SSO session may still be open, close all browser windows                                              |
| `failed`   | Set by the web app when the request did not get through (network, 429, 403): the session may still be active, "Sign out again" |
| `login-expired` | Set by the API's callback (FT-094): the sign-in came back refused (too old, or not this browser's flow), nobody is signed in; "Sign in again" to `returnTo` (same-origin paths only, else Home) |
| other      | Signed out of KNOTS, nothing promised about the SSO session                                                                    |

"Sign in again" links to the API's login. Strings: `shell.signedOut.*` in the core catalog.

## Session expiry: the login when someone is there (FT-094)

A query or mutation answering `401 unauthenticated` calls `redirectToLogin` (once per page
load, never from `/api/v1/auth/` or `/signed-out`). The login starts only when someone is
at the page (`Presence`, `trackPresence`): the page is visible and was used in the last
minute (the page load counts), else at its next use (pointer, key, wheel, touch, focus) or
when it becomes visible again, to the page it is on then. A session that ended while
nobody was there (the idle or absolute timeout, found by a poll or a role's expiry timer,
in a background tab too) so no longer starts a login that sits on the IdP's page past
the login timeout, which made the first sign-in on return fail (the user's report of
2026-11-15).

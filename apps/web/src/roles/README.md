# Role activation (`src/roles/`, LV-041)

One person, several roles, least privilege by default (LV-040 R1 to R8): a session starts
with the person's default role, and the person switches their other **eligible** roles on
for a time box. This folder is the browser side; the API decides every change.

AN-045: a role that needs step-up never opens by default. A person whose eligible roles all
need it (the approvers, the auditor, the admins, the DPOs, HR and Legal) signs in with no
business role active; the top bar then reads **Activate a role to work** (instead of
"Working as: …", `needsActivation` in `model.ts`, warning colour) and the panel says that
no role is active and offers the roles with their step-up hint. Without a role the person
sees at most what an `employee` sees.

| File                    | What                                                                                                                                                                                                                                                                           |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `RoleSwitcher.tsx`      | The top bar's "Working as: SOC L2 · 6 h left ▾". The panel lists the active roles (end time, time left, **Deactivate**; `employee` is "Always on") and the eligible ones (**Activate…**, "Needs a fresh sign-in with MFA", the conflict hint), and links "My role activations" |
| `ActivationDialog.tsx`  | Role, time box (15 min up to the role's maximum, its default preselected), one-line justification (3 to 200 characters, no client data), optional work item. Step-up, refusals                                                                                                 |
| `ActivationsPage.tsx`   | `/roles/activations` (`listRoleActivations`): own activations; an active auditor sees everyone's, and the page says the read is audited                                                                                                                                        |
| `EnvironmentBanner.tsx` | "DEMO" (or "TEST") in the top bar, and "Demo: no MFA" when `GET /me` says `demoPasswordOnly` (every session, while the stack accepts a password alone) |
| `model.ts`              | Pure rules: what the top bar names, the countdown, conflicts in this session, step-up age, time boxes, field checks                                                                                                                                                            |
| `api.ts`                | `activateRole`, `deactivateRole`, `listRoleActivations`; refusals as `RoleChangeError`                                                                                                                                                                                         |
| `hooks.ts`              | The clock, the refetch at expiry, the watch on the role set                                                                                                                                                                                                                    |
| `pending.ts`            | The activation waiting for a step-up                                                                                                                                                                                                                                           |

## How a switch reaches every view

`activateRole` and `deactivateRole` answer with the new `Session`. `applySession`
(`src/home/queries.ts`) puts it into the shared `["me"]` cache entry, so the menu, the top
bar and every component that reads the caller's roles re-render at once, and invalidates
every other query, so the queues, counts and the open page refetch with the new roles. No
reload. `useRoleChanges` does the same for changes this window did not make (another
window, the identity provider) and announces them in a live region.

## Expiry

`activeRoles[].expiresAt` drives the countdown ("6 h left", "1 h 20 min left", "12 min
left", "under 1 min left"). One second after the first time box ends, the switcher asks
`GET /me` again (up to three more times, 5 s apart, if the server still lists the role);
the server has dropped the role by then. The role leaves the menu and the views refresh;
a notice by the switcher and the live region say "SOC lead ended: the time box ran out."

## Step-up

`approver`, `incident_responder`, `soc_lead`, `auditor` and `platform_admin` need a
step-up younger than `stepUpMaxAgeSeconds` (5 min). When `stepUpAt` is older, the dialog
does not call the API: it keeps the entry in this tab's `sessionStorage` (`pending.ts`: role,
minutes, justification, work item, time; at most 10 minutes; read once and removed) and
shows **Confirm sign-in**, a link to `/api/v1/auth/step-up?returnTo=<this page>`. Back on
the page, the dialog opens with the same values and sends them once. The same happens when
the API answers `401 step_up_required` (only same-origin `/api/v1/auth/*` paths are
followed). A second refusal shows the link again; nothing loops.

## Conflicts

`GET /me` `conflicts` (R3: the auditor works alone, a platform admin never with a business
role). A role blocked by an active role of this session shows "Auditor works alone.
Deactivate Approver first." and its Activate button is disabled. The API also counts the
person's other sessions and answers `409 role_conflict` with `conflictsWith`; the dialog
names those roles.

## Rules

- No keyboard shortcut activates or deactivates a role: `assertSafeShortcut`
  (`src/shell/shortcuts.tsx`) refuses ids with `role`, `activat` or `elevat`, and only the
  dialog's button sends.
- The switcher button's accessible name is always "Working as"; the role and time left are
  its description. A role such as "Approver" in the name would match a page's
  "Approve" button queries.
- Refusals keep only the reason slug, contract role names and a number, never response text.
- The environment comes from the build, `VITE_KNOTS_ENVIRONMENT`: `demo` (default),
  `test`, or `none`. A config endpoint or a `getMe` field would let one image serve
  several environments (see LV-041 "Contract change needed").

## The Workstation look (RD-027)

- `/roles/activations` has a page header ("My work › My role activations"; for an active
  auditor "Compliance › Role activations") and one window, "Activations"
  (`roles.activations`), with the kit's `DataTable` (stacked cards below 40 rem). The
  table keeps its name "Role activations, newest first"; the status is a `Chip`.
- The switcher button is a raised top bar button, pressed in while its panel is open; the
  panel is a raised face panel (full width below the bar on a phone). Activate and
  Deactivate are the kit's small `Button`s.
- The activation dialog is a modal window: the global `windowFace`, `bevelRaised`,
  `titlebar titlebarActive` and `bevelWell` classes, the `key` icon, and **no window
  controls**: a "Collapse Activate a role" button would answer the e2e helper's
  substring search for the dialog's "Activate" button.

## Tests

`units.test.ts` (rules, refusals, pending), `roles.test.tsx` (every state in the real
shell: activate, validation, work item, menu refresh, refusals, step-up ahead and from the
API, the retry after the step-up, conflicts and deactivation, expiry, banner, activations
page, no shortcut), `a11y.test.tsx` (light and dark).

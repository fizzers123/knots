# Platform views (`src/admin/`, KN-023)

The automation rules and the topology, registered in `routes.tsx` at the paths the menu
(KN-021) links: `routePaths.adminAutomations` (`src/shell/paths.ts`) and
`adminRoutePaths.topology` (`./paths.ts`). NB-070 (ADR 0021 section 8): the sources
dashboard and the capability page (SM-021) merged into Platform › Capabilities
(`src/capabilities/`, at `adminRoutePaths.capabilities`); `/admin/sources` redirects there.
"Needs attention" (`attention.tsx`, the home page) links a source's Bronze card on its
capability page; the PROD canaries (`CanaryHealth.tsx`) show on the capabilities list.

| Path                  | Who                                                 | Operations                                                                                                                 |
| --------------------- | --------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `/admin/topology`     | `platform_admin`, `soc_lead`, `auditor` (read only) | `getTopology` every 5 s; `verifyAuditChain` on demand (auditors)                                                           |
| `/admin/automations`  | `soc_lead` (manage), `platform_admin` (read)        | `listAutomationRules`, `enableAutomationRule`, `disableAutomationRule`, `listAutomationRuns`                               |

Every other role (auditors included, as in the menu) gets a no-access message and the
page never asks the API for the data. `access.ts` mirrors the policy (`RULES` and
`_enable_automation` in `vibesoar_policy`); the API decides every request.

## Topology (GP-011): the live star

`TopologyPage.tsx` at `adminRoutePaths.topology` (`/admin/topology`), the live version of the
pitch's tab 01: one core and one connector per product. Data model `topology.ts` (pure,
unit-tested); styles `Topology.module.css` (tokens only, both themes, no inline style).

- **Who:** `maySeeTopology` (`flow.read`: platform admins, SOC leads, auditors; the API also
  needs `canary.read`, which the policy grants to the same three roles). Everyone else gets the
  no-access message and the page asks nothing.
- **Headline and metrics:** products, the mesh without a core (`n × (n − 1) / 2`), connectors,
  products healthy, entities, signals in 24 h, work items, audit records.
- **Simulated:** a notice from `connectorMode` (the connector configuration) says when the
  products are the demo's mock world; simulated nodes are drawn with a dashed disc and carry a
  "Simulated" badge. Nothing is shown as the real product.
- **The star (SVG, no library):** KNOTS in the centre, nodes on one ring grouped by capability
  (contract order, one empty slot between groups, the group's arc and label behind it). Each
  edge has arrowheads for its direction (into the core: KNOTS reads; to the product: KNOTS
  acts; both) and a class per live state (ok solid, degraded dashed amber, unavailable and
  circuit open dotted red). A node is a button (`aria-pressed`, keyboard Enter or Space) named
  "id, product, state, direction"; the SVG is a named group with a description of the counts.
- **Node panel:** product, id, state, simulated, connector or source; the health check (state,
  age, the sanitized message when not ok) and the intake (last poll, when it turns degraded);
  what KNOTS reads (query kinds, `events`) and does (the action catalog with risk classes);
  calls recorded in 24 h, last contact, signals (24 h, 7 d), actions run, errors, entities;
  the flows that read it with their PROD version, runs and canary. "Back to the scale" shows
  the overview again. Times are relative to the server's `generatedAt` (no clock skew).
- **Open flow (GP-013):** each flow in the panel has an "Open flow" link in the admin button
  style to `flowRoutePaths.flow` (`/admin/flows/$flowId`), named "Open flow <id>" for screen
  readers. `linkableFlowId` (in `topology.ts`) decides: only roles with a flows view
  (`flowAccess(roles) !== "none"`: platform admins, SOC leads) and only a flow id that matches
  `FLOW_ID_RE`; auditors keep the read-only list, anything else stays text.
- **Live strip ("It is real"):** the newest flow runs, canaries, action runs, context fetches
  and source polls: time, kind, ids, duration, outcome. `refetchInterval` 5 s
  (`TOPOLOGY_REFRESH_MS`), not in a background tab; "Pause live updates" stops it.
- **Table** of every product (attention first) with a button that opens its panel, and the
  **totals**: entities by kind and their links, work items by type (canary items count
  nowhere), signals and runs, the audit chain head. **Verify the audit chain** runs the existing
  `verifyAuditChain` for auditors (the API lets only auditors verify); everyone else reads
  "Auditors verify the chain".
- **Failures:** a failed call or a body that fails the zod schema shows an alert with retry.

- **By layer (LY-021, `TopologyBands.tsx`, `topologyBands.ts`):** the same nodes in three
  bands left to right below the star: *Bronze* (every product as source or connector, with
  its Bronze items from `getLayers` and its signals in 24 h; a node button opens the same
  panel as the star), *Silver* (the Silver flows and the stores: signals, entities, links)
  and *Gold* (the Gold flows, work items, action runs, audit records and the capabilities).
  A flow's band is its `layer` in `listFlows`; flows the list does not name are listed apart.
  Flow links follow GP-013 (`linkableFlowId`); auditors read ids. A failed layer count only
  adds a notice. Each band is a region headed by the layer's literal name, "Bronze",
  "Silver" or "Gold" (`h3` under "By layer", the shared `layers.layer.*` names, set large
  with `.bandHeading`), with its `admin.topology.bands.<layer>.hint` below as the
  explanation (BD-007). Tests: `topologyBands.test.tsx`.

The sidebar entry Platform → Topology comes from `src/home/menu.ts` (not owned by GP-011; see its report).

Tests: `topology.test.tsx` (layout, codes, the mesh sum, arrows, relative times, defaults; the
page: metrics, nodes, edges, panel from the star and the table, the failed health check,
totals, the auditor's verify, the live strip, polling and pause, no access, failures, a11y,
ids and no inline style in both themes; GP-013: the Open flow link for admins and SOC leads
with its href, none for auditors, only well-formed ids, reachable by keyboard).

## Capabilities (SM-021, merged)

NB-070 replaced SM-021's capability page with Platform › Capabilities (`src/capabilities/`,
ADR 0021 section 8): steps, decision points with their notebooks and canaries, actions and
products are on the capability page there.

## Canary health and rollback (LV-021, LIVE L7, L10)

`CanaryHealth.tsx` shows `getCanaryOverview` (refreshed every minute) for platform admins
and SOC leads (`maySeeCanaries`; auditors read canaries through the API and the audit
trail). Degraded first, then failing, unknown and passing.

- Each flow or automation rule: name (linked), subject, PROD version, state (passing,
  failing, unknown, degraded), the last failure with its step and the failed runs in a row,
  and the **last run** step by step (`listCanaryRuns`, `limit: 1`): event injected, signal
  stored, work item correlated, context sections, automation dry run, closed, each with its
  status, duration and message (step and field names, counts; no values).
- **Roll back to vN** for a degraded flow (`offersRollback`), for any platform admin
  (`mayRollback`); SOC leads read "A platform admin can roll PROD back to vN." The dialog
  shows what PROD runs now, the failed step and the target, says that no second person is
  needed, requires a reason (audit trail) and sends `{ fromVersion, toVersion, reason }`.
  `409 not_degraded`, `no_previous_version`, `version_mismatch`, `refused_by_database`,
  `403`, `429` and step-up are explained (`flows/contentErrors.ts`, `flows/parts.tsx`). After
  a rollback the flows and canary queries reload and a status says a rollback canary runs.
- Where: the **admin home** (`CanaryCard` in `src/home/HomeDashboard.tsx`, only what needs
  attention: `<CanaryList attentionOnly />`), the **flows overview** (`<CanaryPanel />`)
  and the **automation rules** page (`subject="automation"`).
- Each automation rule card also lists its **scenario tests** (`AutomationScenarios.tsx`,
  `listAutomationScenarios`, `listAutomationScenarioRuns`): each scenario with its
  expectations and the newest TEST run of the newest commit, read only.

Tests: `canary.test.tsx` (every state, the steps, rollback with its body and every 409
reason, SOC lead without the button, the home card, automations), and `src/tags/a11y.test.tsx`.

Dev: `devHandlers.ts` lets `vite dev` sign in as `admin2` (platform admin) or `pfrei` (SOC
lead) with `localStorage.setItem("vibesoar.dev.user", "admin2")`, and lists the demo's
connected products (`GET /connectors`). The decision flows, decision points and their
canaries (step `decision_recorded`) are in `src/flows/devHandlers.ts`.

## Sources (merged)

NB-070: the sources dashboard merged into Platform › Capabilities: each source is a Bronze
card on its capability page (health, last item, lag, volume per UTC day), and
`/admin/sources` redirects to the list. `attention.tsx` and `chart.ts` stay for the home
page's "Sources" window; its "needs attention" lines link the source's card on its
capability page (`#source-<id>` focuses it).

## Automation rules

- One card per rule: name, description, enabled state, a "Four-eyes" badge when
  enabling needs two SOC leads, the trigger in words, the conditions, the response
  playbook id, and the highest action risk.
- **Four-eyes enable** (risk medium or higher, or `requiresApproval`): the first SOC
  lead's "Request enable" records the request (`enableRequestedBy`); the card then shows
  "Enable requested by X, waiting for a second SOC lead." The requester sees "Approve
  and enable" disabled with the explanation; another SOC lead approves and the rule is
  on. Rules without four-eyes are enabled in one step. Every enable and disable asks
  for a reason (kept in the audit trail), checked with
  `schemas.EnableAutomationRuleBody` / `DisableAutomationRuleBody`. `403
second_person_required`, `409 already_enabled` and other refusals are explained and
  the list reloads.
- **Recent runs** (last 5): time, the signal or work item that fired the rule, the work
  item (a link only for roles that read work items, so not for platform admins), the
  outcome badge (started, skipped, succeeded, failed) and the note. A failed runs call
  degrades that section only.
- Platform admins see everything read only, without buttons.

Strings: `messages.ts` (`admin.*`, glossary terms). Tests: `chart.test.ts` (series,
geometry, access mirror), `sources.test.tsx`, `attention.test.tsx` (reasons, order, links,
the home widget), `automations.test.tsx` and
`a11y.test.tsx` (both themes), against MSW.

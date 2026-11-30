# Flows UI (`src/flows/`, KN-025)

> **NB-070 (ADR 0021 section 8):** flows are notebooks of their capability now. `/admin/flows` redirects to Platform › Capabilities (`src/capabilities/`), and one flow, its versions and its diff redirect to the notebook that continues it (`resolveLegacyNotebook`). Until the cut-over the pages below render inside that notebook page (their title in its h1, their names unchanged); a flow without a notebook (ingest, correlate, route) keeps its page here. The flows list (`FlowsPage.tsx`, its bands by layer) is gone: "Sync from repository", the versions waiting for your promotion and the PROD canaries moved to Platform › Capabilities.

The admin views of the data flow's **flows** (ADR 0011, glossary "Data flow"): Jupyter
notebooks in the flow repository, deployed to TEST and promoted to PROD by another
platform admin. Built against the contract and MSW; the API is KN-014.

| Path (`paths.ts`) | View | Operations |
|---|---|---|
| `/admin/flows` (`routePaths.adminFlows`, linked by the menu) | "Waiting for your promotion" (platform admins); flows by stage, then by source: on or off, TEST and PROD versions, latest flow run per environment; "Sync from repository" | `listFlows`, `listFlowRuns` (`environment`, `limit: 1`), `syncFlowVersions` |
| `/admin/flows/$flowId` | TEST and PROD side by side, every flow version, recent flow runs (filter TEST / PROD), enable and disable | `getFlow`, `listFlowRuns`, `enableFlow`, `disableFlow` |
| `/admin/flows/$flowId/versions/$version` | Commit, branch, author, both SHA-256; the promotion checklist (in TEST); "Deploy to TEST", "Promote to PROD"; scenario tests; shadow runs; test report with coverage, the notebook read-only, the flow test | `getFlow`, `getFlowVersionContent`, `getFlowTestReport`, `getFlowPromotionGate`, `listFlowScenarios`, `listFlowScenarioRuns`, `startFlowScenarioRuns`, `listFlowShadowRuns`, `startFlowShadowRun`, `deployFlowVersionToTest`, `promoteFlowVersionToProd` |
| `/admin/flows/$flowId/diff?from=<n>&to=<n>` | Cell-by-cell and line-by-line diff of two versions and of the flow test, computed in the browser; default PROD → TEST | `getFlow`, `getFlowVersionContent` |

## Who sees what

- `platform_admin` manages; `soc_lead` reads flows and run metrics, without any control;
  every other role (including `auditor`, as in the menu) gets "no access" and no flows
  request is made. `permissions.ts` mirrors `vibesoar_policy`; the API decides.
- Flow runs show counts, timings, status and the error summary (error classes only),
  never record contents.

## Deploy and promote (four-eyes, NFR-05)

- **Deploy to TEST** mirrors `_deploy`: a passing report at 100% coverage, and the version
  is `tested` or `retired`. The dialog shows the commit and sends `{ commitSha, note? }`.
- **Promote to PROD** mirrors `_promote` and is disabled, with the reasons listed and
  linked by `aria-describedby`, when the signed-in admin is the commit's author or deployed
  the version to TEST (`own_deployment`), without a
  passing 100% report (the `getFlowTestReport` result wins over the version record), when
  the version is not in TEST, or when the loaded notebook or test does not match the
  registered hashes. The dialog shows commit, branch, author, coverage and both SHA-256,
  needs a review note and the "I reviewed" checkbox, and sends exactly those values back
  (`FlowPromote`). Server refusals (`own_commit`, `own_deployment`, `test_insufficient`,
  `test_run_missing`, `hash_mismatch`, …) are explained from `details.reason` (or the code),
  never the message; `401 step_up_required` offers the same-origin step-up link.
- **Waiting for your promotion** (`waiting.tsx`): versions in TEST with a passing report
  at 100% coverage, neither written nor deployed by the caller
  (`versionsWaitingForPromotion`), oldest deployment first. Shown at the top of the flows
  list for platform admins and exported for the home page (WP3):
  `useFlowsWaitingForPromotion()` (asks nothing unless the caller manages flows) and
  `<FlowsWaitingForPromotion headingLevel? />`. Each "Review and promote <flow> v<n>" link
  opens the version page at `#promote`, which focuses "Promote to PROD" once it can be used,
  so the dialog is one click away; a blocked button is never focused. The dialog, the
  review note, the checkbox and every check stay as they are.
- Enable and disable need a reason, which the API keeps in the audit trail.
- Every response is validated with the generated zod schema and every body with the
  generated body schema before it is sent (`api.ts`).

## Content tests (LV-021, ADR 0015)

Content people write is tested for its **effects** while PROD keeps running. The version
page shows the evidence where the promotion is decided:

- **Promotion checklist** (`PromotionChecklist`, versions in TEST): the five checks of
  `getFlowPromotionGate` in order, each passed, waived, running or not passed, with its
  evidence: the flow test (tests run, failed, coverage, when), the latest TEST flow run
  (version, status, rejected records), the scenarios ("2 of 2 passed for this commit", the
  failed and not-run ones by name), the shadow runs ("3 of 3 PROD batches compared with
  PROD version 1", same / changed / new / missing and the changed fields with counts, or
  "Waived" for a flow's first promotion) and four-eyes. A failed check says why in plain
  language (`flows.gate.refusal.*`).
- **Promote to PROD** is enabled only when the gate allows it, the page's own checks pass
  (author, deployer, report, hashes) and the shadow runs are loaded; the reasons are listed
  once (`mergeBlockers`) and linked by `aria-describedby`. The dialog repeats the scenario
  and shadow evidence and sends `reviewedShadowRunIds`: the completed shadow runs against
  the version PROD runs now, exactly those the page showed. A `409` refused by the gate
  carries `details.gate` (`PromotionRefusedError`, validated with the gate's zod schema);
  the checklist is replaced with it and the dialog explains the reason.
- **Scenario tests** (`ScenarioResults`, `#scenario-results`): one card per scenario of the
  commit (`scenarios/*.yaml`): what it injects, every expectation in the scenario's own
  values (signals, the work item with type, priority and team, context sections,
  automation runs as dry runs) and the newest TEST run of exactly this commit: passed,
  failed, could not run, running or not run. A failure marks its expectation and names
  the reason and the **field names** ("Different values in: priority"), never values. An
  error run's class is explained (`FlowRunFailed`, `ScratchUnavailable`, `Timeout`, …).
  "Run all scenarios on TEST" (platform admins, not for a retired version) sends the
  commit again; the list polls every 3 s while a run is running.
- **Shadow runs** (`ShadowRuns`, `#shadow-runs`): the totals of the completed runs against
  the current PROD version, "Every compared record is the same as in PROD" or the changed
  fields, and every run (started, versions, status, batches, records, changed fields). A run
  against an older PROD version is marked and does not count. "Start a shadow run"
  (platform admins, a version in TEST of an enabled flow with a version in PROD).
- Start refusals (`scenario_runs_running`, `stale_commit`, `no_scenarios`,
  `scenario_invalid`, `not_in_test`, `no_prod_version`, `flow_disabled`,
  `shadow_run_running`, `retired`, `429`) are explained (`contentErrors.ts`).
- **Canaries** on the flows overview: `CanaryPanel` from `src/admin/CanaryHealth.tsx` (see
  `src/admin/README.md`), with "Roll back to vN" for a degraded version
  (`useRollbackFlow` in `contentApi.ts`).

Files: `contentApi.ts` (queries, mutations, `canaryQueryKey`), `contentChecks.ts` (pure
helpers), `contentErrors.ts`, `ContentTests.tsx`. Dev mocks: `devHandlers.ts` (a flow with a
failed scenario, a ready one, a degraded one whose rollback works, and the KNOTS Simple
decision flows of the capability page with `listDecisionPoints` and their canaries, whose
only step is `decision_recorded`). The flows overview has a section per decision stage
(`detect`, `score`, `assess`, `triage`).

## Layers (LY-021, ADR 0019 section 2)

- **Platform → Flows in three bands**, left to right in reading order (`LayerParts.tsx`, `layerBands.ts`). Each band is a region headed "Bronze", "Silver" or "Gold" (`h2`, the shared `layers.layer.*` names), with the layer's hint below. The same three names head the sidebar's Platform groups, the topology's bands and the sections of the Pipeline page (BD-007).
  - *Bronze*: every source from `getLayers` and every source a Silver flow reads, with its Bronze items and size and the Silver flows that read it. `portal` shows "Not recorded in Bronze". For `connector.read` roles (`readsConnectors`), a "Connector" column links each source to its connector page, `connectorRoutePaths.connector` (`SourceConnectorLink` in `src/connectors/links.tsx`, BD-007). The source id is the connector id. A source that is no connector definition (`portal`) says "No connector". While the definitions load, or if they fail, the cell stays empty and the counts stay.
  - *Silver*: the source flows.
  - *Gold*: the enrich and decision flows.

  Inside a band the stage sections are as before, now as `h3`. Each flow carries its label, "Silver · normalise" or "Gold · score". The layer always comes from the API's `layer`, never from the stage in the client. A flow whose answer has no layer is listed in a band "Layer not reported". If the layer status fails, only the Bronze band says so.
- **The flow page**:
  - its layer and "Reads and writes" (Bronze → Silver, or Silver → Gold);
  - **Counts per layer** for a source's Silver flow, the list "From Bronze to Gold": each step is headed by its layer's name ("Bronze", "Silver", "Gold" as `h3`, BD-007), then its counts:
    - Bronze items and the Silver outcomes of the last 24 hours (`getBronzeStats` with `sourceId`);
    - Gold work items opened and joined, from `getLayers`, whose window is the API's (the retention), and the page says so.

    Gold flows say counts are kept per source.
- **Recorded shadow run** (`RecordedShadow.tsx`): "Shadow run on recorded batches" next to "Start a shadow run". It is offered to platform admins, on a startable version of a Silver flow with a source. The dialog has a window, at most 7 days long and within the last 7 days, never in the future, and 1 to 50 batches. It sends `{ commitSha, batches, recorded: { from, to } }`. A recorded run in the table shows "Recorded:" with its window. `recorded_window` and `not_recorded` are explained.
- **Reprocessing** (`Reprocess.tsx`, `reprocessApi.ts`) on a Silver flow's page:
  - Everyone with a flows view reads the runs: request, window, reason, justification, status, decider and counts. The list refreshes every 5 s while a run is approved or running.
  - A platform admin gets "Reprocess rejected items". The dialog takes a window within the Bronze retention (`getLayers` `retention.unlinkedDays`), a reason from the catalog, a justification and an optional note, and sends the PROD version the admin saw. A short justification, one with a line break or a reversed window is refused before anything is sent (`window.ts`, `WindowFields.tsx`).
  - A SOC lead approves or rejects a `requested` run with an optional note, naming the requested PROD version again. The lead's own request and a request whose PROD version changed show why they cannot be decided.
  - Refusals are explained from `details.reason` (`layerFlowErrorKey`).



- Markdown cells: the server's sanitized `html` through `MarkdownHtml` from `../activity`
  (DOMPurify again, the feed's allowlist: no img, svg, script, style, handlers). Headings
  are shifted down two levels first so the page keeps one h1 (`demoteHeadings`); the
  source is shown as text when `html` is empty.
- Code and raw cells, text and error outputs, the flow test and the diff: text in `<pre>`,
  escaped by React. Nothing executes.
- Image outputs: `png.ts` checks the base64, the PNG signature and the IHDR chunk; anything
  else is "removed". **A valid PNG is described as text (size in pixels and KB) and not
  displayed**. The CSP never allows `data:` images; since ADR 0023 it allows `blob:` images
  (`img-src 'self' blob:`), so showing plots would need only a change here (decode the
  checked PNG into a `blob:` URL), which is outside this feature.

## Files and tests

`api.ts` (queries, mutations, error keys), `permissions.ts`, `png.ts`, `diff.ts`, `paths.ts`,
the pages (`FlowsPage`, `FlowPage`, `VersionPage`, `DiffPage`), `Notebook.tsx`, `Dialog.tsx`,
`parts.tsx`, `Flows.module.css` (tokens only, no inline styles; the coverage bar is a
`<meter>`), `messages.ts` (`flows.*`, glossary terms).

Tests against MSW (`test/fixtures.ts`): `flows.test.tsx` (access per role, grouping, run
metrics, sync, enable/disable, response validation), `waiting.test.tsx` (the waiting list,
own commit and deployment left out, the focused promote button), `promote.test.tsx` (author blocked,
coverage and failing reports, not in TEST, hash mismatch, the confirmed body, server
refusal, step-up, deploy), `xss.test.tsx` (the activity feed's payloads in markdown cells,
sources, outputs, fake PNGs, the test file and the diff), `a11y.test.tsx` (both themes),
`units.test.ts`, `content.test.tsx` (the checklist passed, failed, missing, running, could
not run; shadow diff, stale, identical, insufficient, waived; starting runs; the gate's 409),
`contentUnits.test.ts`, `devHandlers.test.ts` (every dev mock answer passes the zod schemas),
`layers.test.tsx` (LY-021: bands, labels from the API's layer, counts per layer, reprocess
request and decisions, the recorded window).

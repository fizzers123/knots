import type { FeatureMessages } from "../i18n";

/**
 * Strings of the flows views (KN-025). Terms follow docs/glossary.md, "Data flow": flow,
 * stage, flow test, coverage, flow repository, flow version, TEST / PROD (flows), deploy to
 * TEST, promotion, flow run, rejected record. The decision stages (SIMPLE S2, ADR 0016) have
 * one decision point per flow and no source; the `flows.layer*` keys are the layers on the
 * flows views (LY-021, ADR 0019 section 2).
 */
export const messages = {
  en: {
    "flows.page.title": "Flows",
    "flows.page.intro":
      "Each flow is a Jupyter notebook for one step of the data flow, versioned in the flow repository. A platform admin deploys a version to TEST; another platform admin promotes it to PROD.",
    "flows.forbidden":
      "Flows are for platform admins and the SOC lead. Your role has no access to them.",
    "flows.readOnly": "Read only: you can see flows and their run metrics, not change them.",
    "flows.loading": "Loading…",
    "flows.none": "None",

    "flows.waiting.title.one": "1 version waiting for your promotion",
    "flows.waiting.title.other": "{count} versions waiting for your promotion",
    "flows.waiting.intro":
      "In TEST with a passing flow test at 100% coverage, written and deployed by another platform admin. Review the version, then promote it.",
    "flows.waiting.link": "Review and promote {name} v{version}",
    "flows.waiting.meta": "Written by {author}, deployed to TEST by {deployer}",
    "flows.audited": "The reason is kept in the audit trail.",

    "flows.stage.ingest": "Ingest",
    "flows.stage.ingest.hint": "Reads a source's input into KNOTS.",
    "flows.stage.normalise": "Normalise",
    "flows.stage.normalise.hint": "Turns a source's records into signals.",
    "flows.stage.enrich": "Enrich",
    "flows.stage.enrich.hint": "Adds context such as the service and its owner.",
    "flows.stage.correlate": "Correlate",
    "flows.stage.correlate.hint": "Links signals with each other and with work items.",
    "flows.stage.route": "Route",
    "flows.stage.route.hint": "Sends signals to the right team's queue.",
    "flows.stage.detect": "Detect",
    "flows.stage.detect.hint": "KNOTS Simple rules over signals: which rule fires on which signal.",
    "flows.stage.score": "Score",
    "flows.stage.score.hint": "A risk score from 0 to 100, explained by its factors.",
    "flows.stage.assess": "Assess",
    "flows.stage.assess.hint":
      "A verdict with a risk class and findings on a proposal, such as a firewall change.",
    "flows.stage.triage": "Triage",
    "flows.stage.triage.hint": "A verdict on a reported item, such as a reported mail.",

    "flows.list.caption": "Flows at the {stage} stage, by source",
    "flows.list.flow": "Flow",
    "flows.list.enabled": "On or off",
    "flows.list.source": "Source: {source}",
    "flows.list.noSource": "Not tied to a source",
    "flows.list.empty": "The flow repository has no flows yet.",

    "flows.enabled.on": "Enabled",
    "flows.enabled.off": "Disabled",

    "flows.env.title": "TEST and PROD",
    "flows.env.TEST": "TEST",
    "flows.env.TEST.hint": "Runs on synthetic batches only.",
    "flows.env.PROD": "PROD",
    "flows.env.PROD.hint": "Runs on the real signals; only the promoted version.",
    "flows.env.empty": "No version",

    "flows.sync.action": "Sync from repository",
    "flows.sync.pending": "Syncing…",
    "flows.sync.done.one": "{count} new flow version registered. Repository head:",
    "flows.sync.done.other": "{count} new flow versions registered. Repository head:",

    "flows.run.input": "In",
    "flows.run.output": "Out",
    "flows.run.rejected": "Rejected",
    "flows.run.duration": "Duration",
    "flows.run.seconds": "{seconds} s",
    "flows.run.inProgress": "Running",
    "flows.run.none": "No flow runs yet.",
    "flows.run.latest": "Version {version}, started",
    "flows.run.latestTitle": "Latest flow run",
    "flows.runStatus.running": "Running",
    "flows.runStatus.succeeded": "Succeeded",
    "flows.runStatus.failed": "Failed",
    "flows.runStatus.timed_out": "Timed out",

    "flows.runs.title": "Flow runs",
    "flows.runs.caption": "Recent flow runs, newest first",
    "flows.runs.environment": "Environment",
    "flows.runs.all": "TEST and PROD",
    "flows.runs.started": "Started",
    "flows.runs.env": "Environment",
    "flows.runs.status": "Status",
    "flows.runs.counts": "Counts and duration",
    "flows.runs.errors": "Error summary",
    "flows.runs.privacy":
      "Flow runs show counts, timings and error classes only, never record contents.",

    "flows.flow.stage": "Stage",
    "flows.flow.source": "Source",
    "flows.flow.repository": "Folder in the flow repository",

    "flows.toggle.enable": "Enable flow",
    "flows.toggle.disable": "Disable flow",
    "flows.toggle.enableTitle": "Enable {name}",
    "flows.toggle.disableTitle": "Disable {name}",
    "flows.toggle.enableBody": "PROD runs the promoted version of this flow again.",
    "flows.toggle.disableBody":
      "PROD stops running this flow. Signals it handles are no longer processed by it.",
    "flows.toggle.reason": "Reason (required)",
    "flows.toggle.enabledDone": "Flow enabled.",
    "flows.toggle.disabledDone": "Flow disabled.",

    "flows.versions.title": "Flow versions",
    "flows.versions.caption": "Every commit of this flow, newest first",
    "flows.versions.empty": "No flow versions registered yet.",
    "flows.version.label": "Version",
    "flows.version.short": "v{version}",
    "flows.version.title": "{name}, version {version}",
    "flows.version.commit": "Commit",
    "flows.version.branch": "Branch",
    "flows.version.author": "Author",
    "flows.version.committed": "Committed",
    "flows.version.status": "Status",
    "flows.version.coverage": "Coverage",
    "flows.version.coverageValue": "{percent}%",
    "flows.version.deployed": "Deployed to TEST",
    "flows.version.promoted": "Promoted to PROD",
    "flows.version.byWhom": "by {user}",
    "flows.version.notebookHash": "Notebook SHA-256",
    "flows.version.testHash": "Flow test SHA-256",

    "flows.status.draft": "Draft",
    "flows.status.tested": "Tested",
    "flows.status.in_test": "In TEST",
    "flows.status.in_prod": "In PROD",
    "flows.status.degraded": "Degraded",
    "flows.status.retired": "Retired",

    "flows.report.title": "Test report",
    "flows.report.none": "No test report yet.",
    "flows.report.passed": "Passed",
    "flows.report.failed": "Failed",
    "flows.report.tests": "{run} tests run, {failed} failed",
    "flows.report.coverage": "Line coverage: {percent}%",
    "flows.report.sufficient": "Passing at 100% coverage: this version may be promoted.",
    "flows.report.insufficient":
      "Not a passing report at 100% coverage: this version cannot be promoted.",
    "flows.report.uncovered": "Lines the flow test did not run:",
    "flows.report.ranAt": "Ran",

    "flows.actions.title": "Deploy and promote",
    "flows.actions.intro":
      "Deploy to TEST puts this version on the TEST pipeline. Promotion moves it from TEST to PROD and is done by another platform admin, never the commit's author.",

    "flows.deploy.action": "Deploy to TEST",
    "flows.deploy.title": "Deploy {name}, version {version}, to TEST",
    "flows.deploy.body":
      "This version runs on the TEST pipeline with synthetic batches only. The commit is sent with the request, so a stale view deploys nothing.",
    "flows.deploy.note": "Note (optional)",

    "flows.promote.action": "Promote to PROD",
    "flows.promote.title": "Promote {name}, version {version}, to PROD",
    "flows.promote.body":
      "PROD will run exactly this commit; the previous PROD version is retired. You confirm the commit and both hashes below, and they are sent with the promotion.",
    "flows.promote.reviewed":
      "I reviewed the diff, the flow test, the test report, the scenario results and the shadow diff of exactly this commit.",
    "flows.promote.note": "Review note (required)",

    "flows.blocker.ownCommit":
      "You wrote this commit. Another platform admin must promote it (four-eyes).",
    "flows.blocker.ownDeployment":
      "You deployed this version to TEST. Another platform admin must promote it (four-eyes).",
    "flows.blocker.noReport": "The flow test has not run for this version yet.",
    "flows.blocker.testFailed": "The flow test did not pass.",
    "flows.blocker.coverage":
      "Coverage is {coverage}%; promotion needs a passing test at {required}%.",
    "flows.blocker.notInTest": "Only the version in TEST can be promoted. Deploy it to TEST first.",
    "flows.blocker.alreadyInTest": "This version is already in TEST.",
    "flows.blocker.alreadyInProd": "This version is already in PROD.",
    "flows.blocker.draft": "Only a tested or retired version can be deployed to TEST.",
    "flows.blocker.hashMismatch":
      "The notebook or flow test shown does not match the hashes registered for this commit.",
    "flows.blocker.contentUnavailable":
      "The notebook could not be loaded, so it cannot be reviewed for promotion.",

    "flows.notebook.title": "Notebook",
    "flows.notebook.readOnly":
      "The committed notebook, read only. Nothing runs here; outputs are shown as text.",
    "flows.notebook.empty": "The notebook has no cells.",
    "flows.notebook.cell.markdown": "Markdown cell {index}",
    "flows.notebook.cell.code": "Code cell {index}",
    "flows.notebook.cell.raw": "Raw cell {index}",
    "flows.notebook.outputs": "Output",
    "flows.notebook.error": "Error output",
    "flows.notebook.image":
      "PNG image, {width} × {height} px, {size} KB. Not displayed: the content security policy allows images from KNOTS only.",
    "flows.notebook.imageInvalid": "Image output removed: it is not a valid PNG image.",
    "flows.cellType.markdown": "Markdown",
    "flows.cellType.code": "Code",
    "flows.cellType.raw": "Raw",

    "flows.test.title": "Flow test",

    "flows.diff.title": "Compare versions of {name}",
    "flows.diff.open": "Compare versions",
    "flows.diff.compareProdTest": "Compare PROD with TEST",
    "flows.diff.withPrevious": "Compare with the previous version",
    "flows.diff.from": "From version",
    "flows.diff.to": "To version",
    "flows.diff.choose": "Choose a version",
    "flows.diff.option": "v{version} · {sha} · {status}",
    "flows.diff.pick": "Choose two versions to compare.",
    "flows.diff.same": "Both sides are the same version.",
    "flows.diff.noChanges": "No changes.",
    "flows.diff.sourcesOnly": "Cell sources are compared; committed notebooks carry no outputs.",
    "flows.diff.changed": "{type} cell {from} → {to}, changed",
    "flows.diff.added": "{type} cell {to}, added",
    "flows.diff.removed": "{type} cell {from}, removed",
    "flows.diff.unchangedCells.one": "{count} unchanged cell",
    "flows.diff.unchangedCells.other": "{count} unchanged cells",
    "flows.diff.line.same": "Unchanged:",
    "flows.diff.line.add": "Added:",
    "flows.diff.line.del": "Removed:",

    "flows.gate.title": "Promotion checklist",
    "flows.gate.intro":
      "Promotion to PROD needs every line below for exactly this commit: the flow test, a clean TEST run, every scenario test passed on TEST, shadow runs against PROD and a second platform admin. The server decides; this is its answer for you.",
    "flows.gate.allowed": "Every check passed: this version may be promoted.",
    "flows.gate.refused": "Not yet: promotion is refused until every check passes.",
    "flows.gate.evaluated": "Evaluated",
    "flows.gate.unavailable":
      "The promotion checklist could not be loaded, so promotion is not offered. Reload the page.",
    "flows.gate.check.unit_test": "Flow test at 100% coverage",
    "flows.gate.check.test_run": "Clean run on TEST",
    "flows.gate.check.scenarios": "Scenario tests on TEST",
    "flows.gate.check.shadow": "Shadow runs against PROD",
    "flows.gate.check.lint": "Content lint",
    "flows.gate.check.four_eyes": "Four-eyes",
    "flows.gate.mark.passed": "✓",
    "flows.gate.mark.waived": "✓",
    "flows.gate.mark.failed": "✗",
    "flows.gate.mark.running": "…",
    "flows.gate.outcome.passed": "Passed",
    "flows.gate.outcome.waived": "Waived",
    "flows.gate.outcome.failed": "Not passed",
    "flows.gate.outcome.running": "Running",
    "flows.gate.evidence.unitTest":
      "{run} tests run, {failed} failed, line coverage {percent}%. Ran",
    "flows.gate.evidence.noTestRun": "No flow run on TEST yet.",
    "flows.gate.evidence.testRun":
      "Latest TEST flow run: version {version}, {status}, {rejected} rejected records. Started",
    "flows.gate.evidence.otherVersion": "(another version)",
    "flows.gate.evidence.scenarios":
      "{passed} of {total} scenarios passed on TEST for this commit.",
    "flows.gate.evidence.scenariosLink": "See the scenario results",
    "flows.gate.evidence.failed": "Failed: {names}",
    "flows.gate.evidence.missing": "Not run for this commit yet: {names}",
    "flows.gate.evidence.running.one": "1 scenario is running now.",
    "flows.gate.evidence.running.other": "{count} scenarios are running now.",
    "flows.gate.evidence.shadow":
      "{batches} of {required} PROD batches compared with PROD version {prod}.",
    "flows.gate.evidence.shadowLink": "See the shadow diff",
    "flows.gate.evidence.shadowWaived":
      "Waived: this is the flow's first promotion, so there is no PROD version to compare with.",
    "flows.gate.evidence.fourEyes":
      "You are a platform admin other than the author, the contributors and the deployer of this version.",
    "flows.gate.refusal.test_insufficient":
      "The flow test of this version did not pass at 100% coverage.",
    "flows.gate.refusal.test_run_missing":
      "This version has no clean TEST run yet (a run that succeeded without a rejected record).",
    "flows.gate.refusal.scenarios_missing":
      "Not every scenario has run on TEST for this commit yet: {missing}. Run the scenarios.",
    "flows.gate.refusal.no_scenarios":
      "This version has no scenario tests. Add scenarios next to the flow (scenarios/*.yaml) before it can be promoted.",
    "flows.gate.refusal.scenarios_failed":
      "Scenario tests failed on TEST for this commit: {failed}. Fix the flow or the scenario and run them again.",
    "flows.gate.refusal.shadow_insufficient":
      "Shadow runs compared {batches} of the {required} PROD batches promotion needs. Start a shadow run or wait for it to finish.",
    "flows.gate.refusal.shadow_not_reviewed":
      "The shadow runs were not confirmed as reviewed. Review the shadow diff on this page, then promote again.",
    "flows.gate.refusal.author_not_admin":
      "The commit's author is not a platform admin, so it cannot be promoted.",
    "flows.gate.refusal.no_rule": "Only a platform admin may promote a flow.",
    "flows.gate.refusal.wrong_resource": "This is not a flow version that can be promoted.",
    "flows.gate.refusal.lint_blocking":
      "A blocking lint finding of the notebook has no approved waiver: fix it as the finding says, or request a waiver.",
    "flows.gate.refusal.lint_unavailable":
      "The notebook could not be read for the lint, so nothing is promoted.",
    "flows.gate.refusal.lint_config_unavailable":
      "The bank's own lint rules could not be loaded, so nothing is promoted until they can.",
    "flows.gate.refusal.own_waiver_request": "Who requested a lint waiver does not promote on it.",
    "flows.gate.evidence.lint": "{blocking} blocking, {waived} waived, {warnings} warnings",
    "flows.promote.shadowReviewed.one": "1 shadow run reviewed, {batches} batches:",
    "flows.promote.shadowReviewed.other": "{count} shadow runs reviewed, {batches} batches:",

    "flows.scenarios.title": "Scenario tests",
    "flows.scenarios.intro":
      "Each scenario injects raw product events into an isolated TEST tenant of the mock world and checks the effects: signals, the work item with type, priority and team, context sections and automation runs. Results for commit",
    "flows.scenarios.run": "Run all scenarios on TEST",
    "flows.scenarios.running": "Scenarios running…",
    "flows.scenarios.none":
      "This version has no scenario tests. It cannot be promoted without them.",
    "flows.scenarios.summary":
      "{passed} of {total} passed, {failed} failed, {error} could not run, {running} running, {missing} not run yet.",
    "flows.scenarios.privacy":
      "Results name expectations and field names only, never record values.",
    "flows.scenario.state.passed": "Passed",
    "flows.scenario.state.failed": "Failed",
    "flows.scenario.state.error": "Could not run",
    "flows.scenario.state.running": "Running",
    "flows.scenario.state.missing": "Not run",
    "flows.scenario.inputs": "Injects: {inputs}. File:",
    "flows.scenario.notRun": "No run on TEST for this commit yet.",
    "flows.scenario.started": "Started",
    "flows.scenario.ran": "Finished",
    "flows.scenario.error.FlowRunFailed": "The flow itself failed on the scenario's input.",
    "flows.scenario.error.UnknownProduct":
      "The scenario names a product the mock world does not know.",
    "flows.scenario.error.HashMismatch":
      "The scenario file is not the one registered for this commit.",
    "flows.scenario.error.ScratchUnavailable":
      "The isolated TEST database could not be created. Ask the platform team; nothing reached PROD.",
    "flows.scenario.error.Timeout": "The scenario did not finish in time.",
    "flows.scenario.error.Lost": "The run was lost (the worker restarted). Run it again.",
    "flows.scenario.error.NoScenarios": "No scenario files were found for this commit.",
    "flows.scenario.error.other": "The run could not check its expectations.",
    "flows.expect.signal.one": "{count} {kind} signal",
    "flows.expect.signal.other": "{count} {kind} signals",
    "flows.expect.signalSeverity.one": "{count} {kind} signal, severity {severity}",
    "flows.expect.signalSeverity.other": "{count} {kind} signals, severity {severity}",
    "flows.expect.noWorkItem": "no work item is created",
    "flows.expect.workItem": "work item: {type}, priority {priority}, team {team}",
    "flows.expect.section": "context section {kind} is {status}",
    "flows.expect.automation": "automation {rule} ends {outcome} (dry run)",
    "flows.expect.mark.held": "✓",
    "flows.expect.mark.broken": "✗",
    "flows.expect.mark.pending": "·",
    "flows.expect.outcome.held": "(held)",
    "flows.expect.outcome.broken": "(did not hold)",
    "flows.expect.outcome.pending": "(not checked yet)",
    "flows.failure.mismatch": "Different values in: {fields}",
    "flows.failure.missing": "Did not happen.",
    "flows.failure.unexpected": "Happened, but the scenario rules it out.",
    "flows.failure.timeout": "Did not happen in time.",

    "flows.shadow.title": "Shadow runs against PROD",
    "flows.shadow.intro":
      "While this version is in TEST, KNOTS also gives it the PROD batches of its source in the sandbox, without any effect, and compares its output record by record with what PROD produced. The candidate's output is dropped after the comparison.",
    "flows.shadow.start": "Start a shadow run",
    "flows.shadow.running": "Shadow run in progress…",
    "flows.shadow.noProd":
      "No version of this flow runs in PROD yet, so there is nothing to compare with. The first promotion waives this check.",
    "flows.shadow.none": "No shadow run yet.",
    "flows.shadow.summary.one":
      "1 completed shadow run of version {candidate} against PROD version {prod}:",
    "flows.shadow.summary.other":
      "{count} completed shadow runs of version {candidate} against PROD version {prod}:",
    "flows.shadow.identical": "Every compared record is the same as in PROD.",
    "flows.shadow.changedFields": "Changed fields (records): {fields}.",
    "flows.shadow.recordsDiffer": "Some records are new or missing compared with PROD.",
    "flows.shadow.batches": "Batches",
    "flows.shadow.same": "Same",
    "flows.shadow.changed": "Changed",
    "flows.shadow.new": "New",
    "flows.shadow.missing": "Missing",
    "flows.shadow.caption": "Shadow runs of this version, newest first",
    "flows.shadow.started": "Started",
    "flows.shadow.compared": "Compared",
    "flows.shadow.status": "Status",
    "flows.shadow.records": "Records",
    "flows.shadow.fields": "Changed fields",
    "flows.shadow.vs": "v{candidate} against PROD v{prod}",
    "flows.shadow.stale": "(PROD has changed since; does not count)",
    "flows.shadow.batchesOf": "{batches} of {planned}",
    "flows.shadow.recordCounts": "{same} same, {changed} changed, {new} new, {missing} missing.",
    "flows.shadow.status.running": "Running",
    "flows.shadow.status.completed": "Completed",
    "flows.shadow.status.failed": "Failed",
    "flows.shadow.privacy": "Only counts and field names are kept, never record values.",

    "flows.tests.error.scenariosRunning": "Scenarios are already running for this version.",
    "flows.tests.error.staleCommit":
      "The version's commit changed since this page loaded. Reload and try again.",
    "flows.tests.error.noScenarios": "This version has no scenario tests to run.",
    "flows.tests.error.scenarioInvalid":
      "A scenario file of this commit cannot be used. Fix it in the flow repository.",
    "flows.tests.error.notInTest": "Only the version in TEST gets shadow runs.",
    "flows.tests.error.noProdVersion":
      "No version runs in PROD, so there is nothing to compare with.",
    "flows.tests.error.flowDisabled": "The flow is disabled, so PROD sends it no batches.",
    "flows.tests.error.shadowRunning": "A shadow run is already in progress.",
    "flows.tests.error.retired": "A retired version is not tested any more.",
    "flows.rollback.error.notDegraded":
      "This version is no longer degraded (maybe someone rolled back already). Reload to see PROD now.",
    "flows.rollback.error.noPreviousVersion":
      "There is no earlier PROD version to return to. Disable the flow or promote a fixed version.",
    "flows.rollback.error.versionMismatch":
      "PROD changed since this page loaded. Reload and check the versions again.",
    "flows.rollback.error.refusedByDatabase":
      "The database refused the rollback: the earlier version has no clean TEST run. Nothing changed.",

    "flows.dialog.cancel": "Cancel",
    "flows.dialog.pending": "Sending…",
    "flows.back.list": "Back to flows",
    "flows.back.flow": "Back to the flow",
    "flows.stepUp.action": "Verify with MFA",

    "flows.error.failed": "The request failed. Try again.",
    "flows.error.invalidResponse": "The server sent an answer KNOTS could not read.",
    "flows.error.forbidden": "Your role may not do this.",
    "flows.error.notFound": "This flow or flow version does not exist.",
    "flows.error.conflict": "The flow changed in the meantime. Reload and check again.",
    "flows.error.invalid": "The request was not valid. Check the fields.",
    "flows.error.rateLimited": "Too many requests. Wait a moment and try again.",
    "flows.error.unavailable": "The flow repository is not reachable right now.",
    "flows.error.ownCommit":
      "You wrote this commit. Another platform admin must promote it (four-eyes).",
    "flows.error.ownDeployment":
      "You deployed this version to TEST. Another platform admin must promote it (four-eyes).",
    "flows.error.testRunMissing":
      "This version has no clean TEST run yet. Let it run in TEST successfully, then promote it.",
    "flows.error.authorNotAdmin":
      "The commit's author is not a platform admin, so it cannot be promoted.",
    "flows.error.testInsufficient": "This version has no passing test report at 100% coverage.",
    "flows.error.notInTest": "Only the version in TEST can be promoted.",
    "flows.error.notDeployable": "This version cannot be deployed to TEST.",
    "flows.error.hashMismatch":
      "The commit or hashes you confirmed are not this version's. Reload and review again.",
    "flows.error.stepUp": "This action needs a fresh MFA confirmation.",
    "flows.error.scenariosMissing":
      "Promotion refused: not every scenario has run on TEST for this commit. The checklist shows which.",
    "flows.error.scenariosFailed":
      "Promotion refused: a scenario test failed on TEST for this commit. The checklist shows which.",
    "flows.error.shadowInsufficient":
      "Promotion refused: the shadow runs have not compared enough PROD batches yet.",

    "flows.layer.label": "{layer} · {stage}",
    "flows.layers.unknownHint":
      "The API did not name a layer for these flows. Sync the repository, or report it.",
    "flows.layers.noFlows": "No flows in this layer.",
    "flows.layers.bronzeIntro":
      "Bronze has no flows: the connectors fetch the items and the intake keeps them. Each source with its Bronze items and the Silver flows that read them.",
    "flows.layers.bronzeCaption": "Sources and their Bronze items",
    "flows.layers.window": "Counts of the window",
    "flows.layers.noSources": "No source reported Bronze items yet.",
    "flows.layers.source": "Source",
    "flows.layers.bronzeItems": "Bronze items",
    "flows.layers.size": "Size",
    "flows.layers.readBy": "Read by",
    "flows.layers.connector": "Connector",
    "flows.layers.noReader": "No Silver flow (the built-in normaliser)",
    "flows.layers.noCounts": "No counts reported for this source.",
    "flows.layers.notRecorded": "Not recorded in Bronze",
    "flows.layers.items.one": "{count} item",
    "flows.layers.items.other": "{count} items",
    "flows.layers.dropped.one": "({count} payload dropped, budget)",
    "flows.layers.dropped.other": "({count} payloads dropped, budget)",
    "flows.layers.duplicates.one": "({count} duplicate)",
    "flows.layers.duplicates.other": "({count} duplicates)",
    "flows.layers.layer": "Layer",
    "flows.layers.inOut": "Reads and writes",
    "flows.layers.inOutValue": "{input} → {output}",
    "flows.layers.countsTitle": "Counts per layer",
    "flows.layers.countsSourceOnly":
      "Counts per layer are kept per source, so only a source's Silver flow shows them.",
    "flows.layers.pipelineLabel": "From Bronze to Gold",
    "flows.layers.silverCounts": "{signals} signals, {ignored} ignored, {rejected} rejected",
    "flows.layers.goldCounts": "{opened} work items opened, {joined} joined",
    "flows.layers.countsWindow": "Bronze and Silver: the last 24 hours.",
    "flows.layers.goldWindow": "Gold: the window of Platform → Pipeline,",
    "flows.layers.countsPrivacy": "Counts only, never a work item, a signal or a value.",
    "flows.layers.refusal.not_recorded":
      "Bronze does not record this flow's source, so there are no recorded items to use.",
    "flows.layers.refusal.recorded_window":
      "The window must lie within the last 7 days and not in the future.",
    "flows.layers.refusal.prod_changed":
      "The PROD version changed since then. Reload the page and request again.",
    "flows.layers.refusal.prod_not_newer":
      "No PROD version newer than the one that rejected these items, or nothing was rejected in the window.",
    "flows.layers.refusal.window_outside_retention":
      "The window reaches beyond the Bronze retention. Choose a later start.",
    "flows.layers.refusal.justification_missing":
      "A justification of 20 to 2000 characters is required.",
    "flows.layers.refusal.own_request":
      "You requested this. Another SOC lead must decide it (four-eyes).",
    "flows.layers.refusal.not_requested": "This request was already decided.",
    "flows.layers.refusal.no_rule": "Your role may not do this.",

    "flows.window.legend": "Window (received by KNOTS)",
    "flows.window.from": "From",
    "flows.window.to": "To",
    "flows.window.problem.invalid": "Enter a start and an end.",
    "flows.window.problem.order": "The window must end after it starts.",
    "flows.window.problem.future": "The window cannot end in the future.",
    "flows.window.problem.tooOld.one": "The window cannot start more than {count} day ago.",
    "flows.window.problem.tooOld.other": "The window cannot start more than {count} days ago.",
    "flows.window.problem.tooLong.one": "The window can be at most {count} day long.",
    "flows.window.problem.tooLong.other": "The window can be at most {count} days long.",

    "flows.recorded.action": "Shadow run on recorded batches",
    "flows.recorded.title": "Shadow run of {name} v{version} on recorded batches",
    "flows.recorded.body":
      "Replays Bronze batches KNOTS already received for this source, next to PROD version {prod} on the same batches, instead of waiting for the next live polls. In the sandbox with PROD's parameters; only counts and field names are kept. At most {days} days back.",
    "flows.recorded.windowRule": "At most {days} days long, within the last {days} days.",
    "flows.recorded.batches": "Batches (at most 50)",
    "flows.recorded.batchesProblem": "Enter a number from 1 to {max}.",
    "flows.recorded.submit": "Start the shadow run",
    "flows.recorded.marker": "Recorded:",

    "flows.reprocess.sectionTitle": "Reprocessing rejected items",
    "flows.reprocess.intro":
      "Items the PROD version rejected can be sent through the intake again with the current PROD version, within the Bronze retention. A platform admin requests it; a SOC lead who did not request it approves, because new signals change what the SOC sees. Stored signals are never rewritten; new ones are marked late.",
    "flows.reprocess.action": "Reprocess rejected items",
    "flows.reprocess.noProd": "Possible once a version runs in PROD.",
    "flows.reprocess.title": "Reprocess rejected items of {name}",
    "flows.reprocess.body":
      "Sends the items rejected in the window through the intake again with PROD version {version}. Only rejected items within the retention ({days} days) are used. A SOC lead approves before anything runs.",
    "flows.reprocess.windowRule": "Within the Bronze retention: at most {days} days back.",
    "flows.reprocess.reason": "Reason",
    "flows.reprocess.reason.vendor_schema_change": "The product changed a field",
    "flows.reprocess.reason.flow_defect": "A defect of the flow rejected valid items",
    "flows.reprocess.reason.intake_limit": "A limit of the intake rejected valid items",
    "flows.reprocess.note": "Note (optional)",
    "flows.reprocess.submit": "Request reprocessing",
    "flows.reprocess.requested": "Reprocessing requested. A SOC lead decides it.",
    "flows.reprocess.none": "No reprocessing was requested for this flow.",
    "flows.reprocess.caption": "Reprocess requests, newest first",
    "flows.reprocess.requestedCol": "Requested",
    "flows.reprocess.windowLabel": "Window",
    "flows.reprocess.why": "Reason and justification",
    "flows.reprocess.statusCol": "Status",
    "flows.reprocess.counts": "Counts",
    "flows.reprocess.decision": "Decision",
    "flows.reprocess.withVersion": "with PROD version {version}",
    "flows.reprocess.countsValue":
      "{selected} selected: {stored} stored, {duplicates} duplicates, {again} rejected again, in {batches} batches",
    "flows.reprocess.status.requested": "Waiting for a SOC lead",
    "flows.reprocess.status.approved": "Approved",
    "flows.reprocess.status.running": "Running",
    "flows.reprocess.status.finished": "Finished",
    "flows.reprocess.status.rejected": "Rejected",
    "flows.reprocess.status.failed": "Failed",
    "flows.reprocess.waitingForLead": "A SOC lead decides.",
    "flows.reprocess.ownRequest": "You requested this; another SOC lead decides.",
    "flows.reprocess.prodChanged":
      "PROD changed since the request; it cannot be decided. Request again.",
    "flows.reprocess.approve": "Approve",
    "flows.reprocess.reject": "Reject",
    "flows.reprocess.approveLabel": "Approve the reprocess request of {by}",
    "flows.reprocess.rejectLabel": "Reject the reprocess request of {by}",
    "flows.reprocess.approveTitle": "Approve reprocessing of {name}",
    "flows.reprocess.rejectTitle": "Reject reprocessing of {name}",
    "flows.reprocess.approveBody":
      "{by} asked to send the rejected items through the intake again with PROD version {version}. New signals are correlated by the normal rules and marked late.",
    "flows.reprocess.rejectBody":
      "{by} asked to send the rejected items through the intake again with PROD version {version}. Rejecting runs nothing.",
    "flows.reprocess.decisionNote": "Note (optional)",
    "flows.reprocess.approvedDone": "Approved. Reprocessing starts.",
    "flows.reprocess.rejectedDone": "Rejected.",
  },
} satisfies FeatureMessages;

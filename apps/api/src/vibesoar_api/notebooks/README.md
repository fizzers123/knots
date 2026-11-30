# The notebook life cycle (`vibesoar_api.notebooks`)

NB-015, [ADR 0021](../../../../../docs/adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md) section 6, ND16. Every notebook of `capabilities/<capability>/` goes through the life cycle of flows and connectors (ADR 0011, 0015, 0018): sync from git, its checks queued to the worker, TEST with a justification, scenarios, a shadow, owner approval where ADR 0018 K5 applies, four-eyes promotion through the gate of its kind (`vibesoar_policy.notebooks`, `docs/history/notebooks/NOTEBOOKS_BACKLOG.md` section 5), degraded and a bounded rollback, the source stop and the capability switch as emergency stops, evidence, the baseline on first start and break-glass. **Nothing here changes what KNOTS sends or runs**: the API registers versions and drives the life cycle; the runtimes read them from NB-021 (Bronze), NB-022 (the API's calls) and NB-034 (Gold) on.

## Routes

Tag `notebooks`, paths from the contract. Who may call what is the `notebook.*` and `capability.*` rows of the active policy (`vibesoar_policy.notebooks.NOTEBOOK_ROUTE_ACTIONS`). Deny by default.

| Route | Who | Audit (one outbox event, no activity entry) |
| --- | --- | --- |
| `POST /notebooks/sync` | `platform_admin` | `notebook.versions_synced` |
| `GET /capabilities/{c}/notebooks/{stem}` | readers | — |
| `GET .../versions/{v}` | readers; the owner team in force of its capability for the version under its approval | — |
| `POST .../versions/{v}/deploy-test` | `platform_admin` (the author too) | `notebook.deployed_to_test` |
| `POST .../versions/{v}/approve-owner` | `approver` of the owner team in force of the notebook's capability (ADR 0024) | `notebook.owner_approved` |
| `GET .../versions/{v}/promotion-gate` | readers | — |
| `POST .../versions/{v}/promote-prod` | another `platform_admin` | `notebook.promoted_to_prod` (with the gate as passed) |
| `POST .../versions/{v}/mark-degraded` | `platform_admin`, `soc_lead` | `notebook.degraded` |
| `POST /capabilities/{c}/notebooks/{stem}/rollback` | `platform_admin` | `notebook.rolled_back` |
| `GET .../versions/{v}/shadow-waivers` | readers | — |
| `POST .../versions/{v}/shadow-waivers` (201) | `platform_admin` (`notebook.deploy`), with a reason | `notebook.shadow_waiver_requested` |
| `POST .../versions/{v}/shadow-waivers/{id}/decision` | another `platform_admin` (`notebook.promote` and the promotion's four eyes), never the requester | `notebook.shadow_waiver_decided` |
| `GET .../versions/{v}/evidence` | `auditor`, `platform_admin` | `notebook.evidence_read` |
| `GET /capabilities/{c}/notebooks/{stem}/kernel` | readers | — |
| `POST /capabilities/{c}/sources/{s}/stop`, `/resume` | `platform_admin`, `soc_lead`; resume by another person | `source.stopped`, `source.resumed` |
| `POST /capabilities/{c}/equivalence-runs` (202), `GET` | `platform_admin`; readers | `capability.equivalence_requested` |
| `POST /capabilities/{c}/switch` | another `platform_admin` (to `gold`), any (to `legacy`) | `capability.switched` |

Readers are `platform_admin`, `soc_lead` and `auditor`. Every mutating event carries the justification (BD-001): the step's own at deploy-test, owner approval, promotion, rollback, stop, resume, equivalence run and switch, the version's for a degrade. Refusals: 403 `forbidden` with `details.reason` for the policy (`no_rule`) and for who the caller is (`own_commit`, `own_contribution`, `own_deployment`, `author_not_admin`, `promoter_not_admin`, `owner_not_in_team`, `owner_conflict`, `same_person`); 409 `conflict` with `details.reason` for the state, and `details.gate` for a refused promotion; the codes are the flow and connector routes' for the same rule. Mutations are rate limited per person (`VIBESOAR_NOTEBOOKS_*_PER_MINUTE`). Every mutating route commits before it answers (BD-011, BD-012; the equivalence run and the switch since FT-002), so the page's refetch finds the change (`tests/notebooks/test_commit_before_answer*.py`).

## Where versions are kept (ND13)

The migration of NB-002 gives the flow kinds their place; the request kinds use the connector tables unchanged:

- **Silver, Gold, Decide, Enrich**: a `flows` row (`capability_id`, `notebook_kind`, `notebook_stem`) and its `flow_versions`, whose `manifest_sha256` (the folder's `capability.yaml`) tells them from a moved flow's history. A new notebook's row id is `<capability>--<stem>`; a moved flow keeps its row and id (`moved_from_path`), its history continues. A notebook's flow row is never enabled here: a Gold notebook runs in its capability's kernel (ND11), a moved Silver flow keeps its switch.
- **Bronze intake, Bronze requests, Act**: one chain of `connector_versions` per notebook, `connector_id = <capability>--<stem>`, with the compiled definition (the source's manifest plus the notebook's requests, ND1), `content_sha256` the notebook's hash, its checks, test, scenario and shadow runs, owner approvals (subject `connector_version`) and activations. `--` is never in a stem or a capability, so the id is never a product's. The loaders of `content` load only the product ids they know, so these rows change nothing that is sent. The first version continues the numbers of its source's connector definition (`legacyConnectorId`) and its first promotion names that definition's PROD version as the one it switches from (the database refuses a first promotion that names none, 0024). A request notebook whose source has no version in PROD is refused (`no_prod_version`), as a new connector is; the shipped notebooks reach PROD through the baseline.
- **The source stop** is a `stop` row of `connector_activations` with the **source** id, the row the connector routes write: one stop stops every request of the source, its connector definition's too.

## Sync

Every commit that touches `capabilities/`, oldest first, from the one after the newest commit a notebook version names. The files are read at the commit (`ContentRepository.list_paths`, `read_path`), hashed file by file, and checked with NB-011's folder rules and compiler (`read_capability`, `.compile(namespaces=...)`, `check_homes`) and NB-010's lint (`Notebook.problems(stem)`). A notebook whose notebook, test, compiled definition or scenarios changed becomes the next version. Refused, never registered (`NotebookSyncResult.refused`, a path and a reason code): `folder_rules`, `kind_mismatch`, `source_homed_twice`, `write_in_read_mode`, `request_conflict`, `gold_output_outside_contract`, `output_undeclared`, `input_undeclared`, `request_undeclared`, `request_name_not_literal`, a missing test (`folder_rules`), a removed scenario of the PROD version (`scenario_removed`). A guardrail or schema refusal of a request notebook is an `invalid` version with its failed checks, as for connectors. Authors are mapped as for flows (`VIBESOAR_FLOWS_AUTHOR_DOMAINS`); a commit of an unmapped author is skipped, and a later version makes it a contributor `?` (flow kinds, blocks promotion) or makes the version `invalid` with `unmapped_author` (request kinds). Commits by `knots@…` are a release's proposal of a request notebook (`origin: upgrade`). Contributors are the authors of every commit to the capability folder since the PROD version. A second flow for a decision point or a source slot refuses the whole sync at the head (409 `decision_flow_exists`, `source_flow_exists`).

**Tier folders (FT-012).** Each notebook lives in its kind's folder (`bronze/`, `silver/`, `gold/`, `decide/`, `act/`, `enrich/`; `vibesoar_connector_sdk.content.layout`). The sync reads the flat layout of before the move only until the content has been moved (`content.read_synced`: until the first commit that holds a notebook in its folder); from then on a notebook at the flat path (`flat_layout`) or in another kind's folder (`wrong_tier_folder`) refuses its folder (`folder_rules` at the file). The commit of an already registered version is read as it is (`facts.read_history`, `history=True`): PROD, rollback, the reading pages, `vs-notebooks check`. The sync gives a flow kind's `flows` row the path its file has now (`_Run.heal_paths`, migration 0041), as it moved a flow's row from `flows/<id>/`. The move of an installation is `vs-notebooks move-tiers` (`tiers.py`): one commit of renames by `knots@…`, one `notebook.layout_moved` record (`headCommitSha`, `commitSha`, `moved`, `renames` by path, `author`), refused while the sync is behind (`unsynced_commits`), nothing on a second run; it needs no owner approval because no hash a version, an approval or a promotion is bound to changes. `NotebookVersion.path` names the notebook's file today, also for a version whose commit holds it at the flat path.

Jobs for the worker (NB-016, NB-034), in the same transaction, queue `notebooks`, ids only: `vibesoar.notebooks.test_version` (`{notebookId, flowId, version}`), `vibesoar.notebooks.run_tests` (`{runIds}` of `connector_test_runs`: the notebook's test with its coverage, its replays and the `replay` check), `vibesoar.notebooks.run_scenarios` (`{runIds, table}`), `vibesoar.notebooks.run_test_pipeline` (`{notebookId, flowId, version}`), `vibesoar.notebooks.gold_equivalence` (`{runId, capability, goldVersion, requestedBy, startedAt, justification}`).

## The gate

`notebook_promotion_allowed` with every fact read from the tables and from git at the version's commit (`facts.py`); the files are hashed again before deploy, owner approval and promotion. For every kind the version is also a flow version (its test at 100 %, its TEST run, the four eyes; for a KNOTS release, origin `upgrade` and author `knots`, the deployer is the first pair of eyes, NB-025); a request notebook's test report is its newest finished test run, its TEST run the newest finished run started after it was deployed. For the flow kinds the deploy's justification and the promotion's `restorePrevious` are read back from their own events (`events.py`; `flow_versions` has no column for them). Flow-kind extras of the flow route: `no_canary`, `source_has_prod_flow`, `decision_has_prod_flow`, `scenario_removed` (with `removedScenarioIds`). An equivalence run may compare the Gold version in PROD (the switch's evidence) or the one in TEST (the gate's `equivalence` check of exactly the candidate). A finished run lists its `code` as the worker wrote it (AN-043): `version_mismatch`, `no_consumer`, `candidate_failed` or `gold_not_current` for a failed run that compared nothing, absent otherwise and for runs recorded before AN-043.

## The read shadow waiver (AN-048, ADR 0018 K7 amendment of 2026-11-20)

The read shadow runs a Bronze candidate on the PROD instance; a version that changes its **endpoint** can never fill it there. An **audited waiver**, four eyes, replaces that shadow and nothing else:

- **When:** only a Bronze intake or requests version in TEST against a PROD version, whose endpoint pair differs from PROD's (`waivers.endpoints`): the **API root** (the compiled `source` block's base path for an intake notebook, the `connector` block's for a requests notebook, against the version it is compared with) or the **instance** (the source's instance in the `connectors` version in TEST, else PROD's; the environment's mock world before that domain's first activation). Both sides are SHA-256 of a canonical form; answers and records carry the hashes and two flags, never a URL. A `connectors` version that cannot be verified gives no pair (no waiver). Refused: `waiver_not_applicable` (another kind, a first promotion), `not_in_test`, `endpoint_unchanged`, `waiver_stale` (the page saw another PROD version or pair), `waiver_exists` (one open or approved per binding).
- **Who:** a platform admin requests (`notebook.deploy`; the deployer may) with a reason; another decides (`notebook.promote` and exactly the gate's `four_eyes` check, `vibesoar_policy.notebooks.shadow_waiver_decision_allowed`): never the requester (`own_waiver_request`), the author (`own_commit`), a contributor (`own_contribution`) or the deployer (`own_deployment`), with a note. The promoter is never the requester either (the gate's `four_eyes`: `own_waiver_request`, 403).
- **The binding:** the version row, its deployment (`deployed_at`), the PROD version (`comparison_row`) and the pair. If any changes before the promotion the gate refuses `shadow_waiver_stale` and names the waiver; a new deployment may request a new one.
- **The record:** one audit record per request and decision, no activity entry (BD-001: a version is no work item), with the ids, the endpoint hashes and the SHA-256 of the reason or note (`reasonSha256`, `noteSha256`), never their text; the decision names the shadow rows it ended (`abortedShadowRunIds`: an approval ends the running shadow, the worker stops reading the candidate). The reason and the note are Markdown, rendered with `vibesoar_markdown` (HTML disabled, nh3) in every answer and never logged. The evidence bundle lists every waiver (`shadowWaivers`); the stored gate names the waiver its shadow passed on.

Tests: `tests/notebooks/test_shadow_waiver.py` (the promotion after an approved waiver, every refusal, the stale binding, the record), `packages/policy/tests/test_shadow_waivers.py`.

## The content lint (AN-071)

The sync lints the notebook of every new version, with its scenario files, using the engine of AN-070. It stores the findings per content hash (`content_lint`). The gate's `lint` check, in every kind's `GATE_CHECKS` before `four_eyes`, refuses `lint_blocking` while a blocking finding has no approved, unexpired waiver. It refuses `lint_unavailable` when the notebook at the commit or the rule set cannot be read. Warnings never block. The waiver of one finding is the lint waiver of [`content_lint`](../content_lint/README.md): it follows the read shadow waiver above, and adds an expiry of at most 90 days and a scope of one rule at one location of one content hash of the version row. Tests: `tests/notebooks/test_lint_waiver.py`.

## Baseline, break-glass and `vs-notebooks`

- **Baseline** (`baseline.ensure_baseline`, `VIBESOAR_NOTEBOOKS_BASELINE_ON_START`, folder `VIBESOAR_NOTEBOOKS_BASELINE_DIR`, default `capabilities/` of the release): on a fresh database every shipped request notebook that compiles and passes the lint becomes its first version in PROD, activated by KNOTS (`notebook.baseline_activated`); where its source's connector definition runs in PROD nothing is activated and the set is proposed once (`notebook.upgrade_proposed`). An empty or missing folder activates nothing; flow kinds have no baseline. `getNotebookVersion` reads a baseline version (no commit) from that folder (`baseline.shipped_notebook`, NB-070), only while the shipped notebook's SHA-256 is the version's `content_sha256`: 409 `hash_mismatch` for other bytes, `repository_unavailable` without the folder or the notebook.
- **Unreadable shipped files** (AN-087, NFR-12): a shipped file the process may not read (its mode, for example 0600 for another uid) leaves out only the notebook it belongs to (its notebook, test or scenarios); the snapshot lists it in `unavailable` with its path and `content_unreadable`, never content, and the baseline does not activate it. `getNotebookVersion` of that notebook answers 409 `content_unreadable` with `path`; every other notebook still answers. An unreadable `capability.yaml` or folder concerns every notebook of that folder. `vs-notebooks check` fails with one `<path>:readable` line per unreadable file. The kernel bridge's `DirectoryRequestsCatalog` refuses only the unreadable notebook's source.
- **`vs-notebooks move-tiers [--repository <path>]`** (FT-012): every notebook of the content repository into its kind's folder, one commit of renames by KNOTS and one `notebook.layout_moved` record; exit 1 with the reason when refused (`unsynced_commits`, `content_moved`, `repository_unavailable`, `no_author_domain`), `moved: 0` when there is nothing to move (runbook section 18, the upgrade step).
- **`vs-notebooks check [--repository <path> | --no-repository]`**: every PROD request notebook against this release (stored hash, today's kinds and guardrails, recompiled from its commit or the shipped baseline). Exit 1 blocks the upgrade.
- **`vs-notebooks activate --notebook <capability>/<stem> --version <n> --reason <text>`**, **`vs-notebooks stop --capability <c> --source <s> --reason <text>`**: break-glass with the database owner role; `connector.break_glass`, chained at once, an audit checkpoint signed (without the key nothing changes).

## What never leaves

Answers, events and refusals carry ids, counts, hashes, request names, schema paths, reason codes and the justification. A version's documents are its committed files (declared request templates and slot names, never a secret, a rendered path or a product response); `tests/notebooks/test_answers.py` sweeps every read route for every role.

## Modules

| Module | What |
| --- | --- |
| `routes.py` | the 19 routes, rate limits, the start hook |
| `content.py` | `capabilities/` at a commit: folder rules, compile, lint, hashes |
| `tiers.py` | FT-012's move of a content repository into the tier folders (`vs-notebooks move-tiers`) |
| `storage.py` | where a notebook's versions are kept |
| `sync.py` | the sync and the worker jobs |
| `facts.py` | the gate's facts per kind |
| `lifecycle.py` | deploy, owner approval, gate, promote, degraded, rollback |
| `owners.py` | the owner team of a capability (ADR 0024): declared, in force, known |
| `sources.py`, `switch.py` | the source stop; the switch and its equivalence runs |
| `reading.py`, `views.py` | the read routes, evidence, the kernel page; contract views |
| `events.py`, `rules.py` | the one event per step; authorization |
| `baseline.py`, `cli.py` | the baseline, break-glass, `vs-notebooks` |
| `waivers.py`, `waiver_steps.py` | the read shadow waiver (AN-048): the endpoint pair, the rows and views; the request, the decision and the list |

Tests: `apps/api/tests/notebooks/` (a temporary git repository per test).

## Owner teams per capability (NB-093, ADR 0024)

The owner approval (K5) of a request notebook comes from the **owner team in force** of its capability (`owners.py`), never from the team the version declares:

- **in force**: `ownerGroupId` of `capability.yaml` at the version of the capability's newest `promote`, `upgrade` or `baseline` activation (any request notebook of the capability; the release's shipped file for a baseline or when nothing is activated). A rollback, break glass, stop or resume never moves it. A file without the field was written before NB-093 and means `VIBESOAR_CONFIG_OWNER_GROUP` (M1);
- **known**: an assignment group of the capability, or `VIBESOAR_CONFIG_OWNER_GROUP`;
- where owner approval is required, the policy fails closed first: 409 `owner_team_missing` (none in force, or the version declares none) and `owner_team_unknown`;
- a version that declares another owner than the one in force is a **change of owner**: it needs the owner approval of the outgoing team, even for a read-only change, and the new owner is in force once it is promoted;
- the approval records its team (`approvals.approver_group_id`; empty for `VIBESOAR_CONFIG_OWNER_GROUP`, which is no assignment group), and the gate counts it only while that team is in force (`owner_not_in_team`). The audit record's `ownerGroup` is the team in force.

# KNOTS promotion backlog: PROD is a protected Git tag

Eleventh backlog, after `docs/history/features/FEATURES_BACKLOG.md`. `CLAUDE.md`, the NFRs, the earlier backlogs and ADRs still apply. Where this file disagrees with them, this file wins. Run state lives in `PROMOTION_PROGRESS.md`. The design is ADR 0027 (draft: `var/orchestration/drafts/promotion/0027-promotion-through-a-protected-git-tag.md`, revised 2026-11-16 to the user's decisions D1 to D9; GP-020 moves it to `docs/adr/` once accepted).

**Issue ids.** `GP-001` to `GP-015` are taken by `docs/history/gaps/GAPS_BACKLOG.md`. This run uses `GP-020` to `GP-026` and `GP-090`, branches `vs-gp0xx-<short-name>`.

What the user asked for, and what this backlog makes of it:

| User's words | Issue |
|---|---|
| 2026-11-07: revisit promotion "so it integrates with Git, where PROD is a protected tag" | ADR 0027, GP-020 |
| 2026-11-15: an auditor answers "who put this rule into production and who approved it" from Git, not by trusting KNOTS's database | GP-021, GP-023, GP-024 |
| 2026-11-15: this also answers KT-N7 and FEATURES item 11 (signed commits or verified pushers) | GP-021, GP-022, GP-090 |
| 2026-11-16 D1: one release tag for the whole content repository | GP-020, GP-023 |
| 2026-11-16 D7: GitLab, the user's own server; KNOTS enforces what GitLab Free does not | GP-021, GP-023 |
| 2026-11-16 D8: always Git; without a remote, KNOTS is the Git server | GP-022, GP-023 |
| 2026-11-16 D9: everything, the legacy `connectors/` and `flows/` included | GP-026 |

Not in this run:

- **GitLab in the demo compose stack or the homelab kit.** GitLab is the user's server on the homelab, too big for the 7 GB VMs (D7). The run uses only the test project and accounts the user gives (stop point 2).
- **A promotion intent, step-up per promotion, or a delegated token** (D5 c), and **a webhook** (D4 a).
- **Signing in the notebook editor for remote mode.** In remote mode the editors export a patch; the person signs and pushes it (ADR 0027 P9).
- **Requiring GitLab Premium.** Its server-side rules are recommended in the runbook and recorded when present; KNOTS decides without them.
- **NB-090 itself** (removing `connectors/` and `flows/`). This run gives it the retirement step (GP-026).
- **Re-creating past promotions in Git** (ADR 0027 P14), layer backends (ADR 0019), suppressions (ADR 0025).

## 0. How the run works

As in the FEATURES run (`docs/history/features/FEATURES_BACKLOG.md` section 0, `scripts/orchestration/README.md`, `AGENT_BRIEF.md`, `var/orchestration/briefs/rules.md`):

- one worktree and one agent per issue (`.worktrees/<branch>`, branch `vs-gp0xx-<short-name>`);
- **at most 4 agents at a time**; at most one slot stack (Docker) at a time on this PC;
- merges one at a time through `scripts/orchestration/mergequeue.sh`; at most 3 attempts per issue;
- push only to `origin` and to the bare repository on knots-test, never a force push; knots-prod only with the user's OK;
- never weaken a test, an acceptance criterion or a security rule; no real names, customers or credentials; secrets are generated or given by the user, kept in the secrets provider or a git-ignored env file, and never printed;
- agents never touch a stack they did not start, never the `vibesoar-*` containers, never the `vibesoar` database;
- **the user's GitLab:** agents use only the test project, the service account and the demo accounts the user gave (stop point 2). They never change the server's settings, users or other projects.

**Nothing builds before ADR 0027 is accepted** (stop point 1). The decisions are in; the user accepts the revised text.

**Frozen paths.** Contracts (`packages/contracts*`), migrations, the API kernel, the policy, `infra/docker-compose.yml`, `e2e/stack/docker-compose.isolated.yml`, `infra/keycloak/import/`, `licenses-allowlist.toml` and every `pyproject.toml` and `package.json` are frozen unless an issue owns them. A needed change goes into the agent's report under "Contract change needed", as an exact diff; the orchestrator applies it as a `[CONTRACT]` commit on the agent's branch. Issues that change contracts regenerate `openapi.json` and `packages/contracts-ts`: the orchestrator merges them one at a time and regenerates on the next branch. `config_runtime/core/` and `vibesoar_worker.config.core` stay byte-identical (their test fails otherwise): an issue that owns one owns both.

**Migration numbers.** The latest migration on `main` is `0046_outbox_system_login_path.py`. GP-020 takes `0047`. Any later migration takes the next free number when its issue starts; at merge the orchestrator sets `down_revision` to the head at that moment.

**Always Git (ADR 0027 P2).** There is no `database` route and no `VIBESOAR_PROMOTION_SOURCE`. Local mode (no remote) is the default: the host stack, `make check` and the demo stack run it, offline. Remote mode is tested offline against `FakeGitServer` and recorded GitLab answers, and live only on the user's test project.

**Existing tests.** Their assertions stay. A fixture that writes commits records them (the import helper of GP-022) or calls the editor writer; that is a fixture change, never a weakened test. A test that cannot be kept goes under "Contract change needed".

**The demo keeps working.** `make demo-reset`, `make demo-play` (0 failed), `make demo-showcase` and `e2e/operators/` pass at the end of the run (GP-090), in local mode. An issue that changes what the demo shows says so under "e2e change needed", and GP-090 restores the demo.

**Two keys (ADR 0027 P1).** No issue may let a tag alone, or KNOTS alone, change PROD. Every existing gate check and refusal code keeps its meaning; Git facts replace database facts only where ADR 0027 P6 says so. No issue weakens a loader check.

**Stop and ask.** The run stops for the user at:

1. ADR 0027: the user accepts the revised ADR before GP-020 starts;
2. GP-021: the user's GitLab: its URL, a test project in its own group set up as ADR 0027 P5 says, the Reporter service account with its two tokens, and fictional demo accounts (`admin1`, `admin2`, `sbrunner`, `pfrei`) with their tokens and signing keys, all into `var/gitlab-test.env` (git-ignored). If they are not there when GP-021 runs, GP-021 closes against answers built from docs.gitlab.com and the live checks move to GP-090;
3. GP-021: if a fact ADR 0027 P6 or P8 relies on is not what the ADR assumes (its "Not verified" list, above all the tag creator in the project events), the agent reports what GitLab does, and the ADR is amended before GP-023 starts;
4. GP-023: before any running installation (the user's stack, knots-test, knots-prod) is adopted (`prod/1`). Until it is adopted, such an installation answers `adoption_pending` to promotions once it runs this code, so the orchestrator deploys there only with the user's OK.

**Isolated stacks.** Slot k uses compose project `knots-pr-k`, `E2E_IMAGE_TAG=pr-k`, env file `var/isolated-pr-k.env`, and the GAPS ports shifted by (70 + k) × 100 (`e2e/stack/README.md`, "The isolated stack"). Remote mode on a slot sets `VIBESOAR_CONTENT_REMOTE_URL` to the user's test project from `var/gitlab-test.env`.

| Slot | Issue | Why it needs a stack |
| --- | --- | --- |
| 1 | GP-022, then GP-023 | local mode: the reset with imports and adoption; then the scanner, break-glass, offline rollback, reconcile, both modes |
| 2 | GP-024, then GP-026 | notebooks, then the legacy connectors and flows, through release tags |
| 3 | GP-090 | the run's proof: live reset, the full e2e suite, `demo-play`, `demo-showcase`, `vs-audit verify`; remote mode on the test project |

## 1. Waves

| Wave | Issues | Starts |
| --- | --- | --- |
| P0 | ADR 0027 accepted | stop point 1 |
| P1 | GP-020 | after P0 |
| P2 | GP-021, GP-022, GP-025 | after GP-020 is merged |
| P3 | GP-023 | after GP-021 and GP-022 are merged |
| P4 | GP-024, GP-026 | after GP-023 is merged (they reuse the scanner and its scope registry) |
| P5 | GP-090 | after everything else is merged |

## 2. Issues

### Wave P1

#### GP-020 ADR 0027 in force: contracts, migration 0047, the pure verification

- **Builds on:** ADR 0027 P3, P4, P6, P8, P12, P14.
- **Build:**
  - `docs/adr/0027-promotion-through-a-protected-git-tag.md` from the draft, Status "Accepted (date, the user's decisions of 2026-11-16)", and one line each in ADR 0011, 0017, 0018 and 0021: "promotion amended by ADR 0027";
  - contracts: `ReleaseManifest` (P3, strict, `knotsRelease: 1`), `ReleaseKind` (`release`, `rollback`, `adopt`, `reconcile`), `PromotionScope`, `ReleaseChange`, `ReleaseTag` (as read), `GitEvidence` (merge requests, approvers, signers, promoter, event, or the local session and route), `PromotionRefusal` (every new reason code of ADR 0027 P8, P10, P11, P13, P14, P15), `ReleaseDraft` (the "Prepare release" answer), the `git` block on `ConfigVersion`, `NotebookVersion`, `ConnectorVersion`, `FlowVersion` and the evidence bundles; routes `GET /promotion/release-draft`, `GET /promotion/releases`, `GET /promotion/releases/{sequence}`, `POST /promotion/reconcile`, `POST /promotion/git-accounts/{login}/confirm`;
  - migration `0047_git_promotion.py`: `release_tags`, `release_tag_changes`, `content_reviews`, `content_commits`, `git_accounts`, `release_tag_id` on `config_activations` and `connector_activations`, the insert-only and state triggers of P12, a downgrade; models in `vibesoar_db.models`; `app_rw` grants as P12 says;
  - `vibesoar_policy.promotion` (pure): `verify_release` over `GitFacts` in the order of P8 steps 1 to 8 (the manifest against the tag, sequence, `previous`, `state` = previous state plus `changes`, `rollback_mixed`, the reconcile and adopt rules, `scope_dropped`), the per-commit rules of both modes (`no_merge_request`, `merge_request_unapproved`, `self_approval`, `approval_stale`, `unsigned_commit`, `commit_not_recorded`), and the facts the existing gates take for step 9. `config_promotion_allowed`, `notebook_promotion_allowed` and the connector and flow gates themselves do not change.
- **Owns:** `docs/adr/0027-*.md` and the one-line notes in `docs/adr/0011`, `0017`, `0018`, `0021`; `packages/contracts/src/vibesoar_contracts/promotion.py` (new) and the additions in `config.py`, `notebooks.py`, `connector_content.py`, `flows.py`; `packages/contracts/openapi.json` and `packages/contracts-ts/` (regenerated); `packages/db/src/vibesoar_db/models.py` (the new tables and columns only), `packages/db/src/vibesoar_db/migrations/versions/0047_git_promotion.py`; `packages/policy/src/vibesoar_policy/promotion.py` (new) and its README row; their tests.
- **Acceptance:**
  - [ ] the manifest model refuses unknown keys, a commit that is not 40 hex, more than 128 KiB, YAML anchors, aliases and tags (through `yaml_safe`), a `state` that does not follow from `previous` and `changes`, a rollback that changes two scopes (tests);
  - [ ] policy tests: each new refusal code has a case that produces exactly it; one release with two scopes where one fails is refused whole; a promoter who authored one of two changed scopes is refused; the merge request approver may be the promoter; an owner approval of capability A does not count for capability B;
  - [ ] the existing gates give the same answers with `GitFacts` as with today's facts for the same people (a parametrised equivalence test over `test_gate.py`'s cases, both modes);
  - [ ] migration tests: upgrade and downgrade on a scratch database; content columns refuse an update, status moves only `accepted` → `tampered`, two accepted rows with one sequence are refused; `promoter_not_author` still refuses;
  - [ ] `openapi.json` and `packages/contracts-ts` regenerated, no drift; `make check`.

### Wave P2

#### GP-021 GitLab facts: the adapter, the settings check, the identities (stop points 2 and 3)

- **Builds on:** ADR 0027 P5, P6, P7, P10; GP-020's `GitFacts`.
- **Build:**
  - `knots.git_server` (new, read-only): a `GitServer` protocol (the merge requests of a commit; their author, approvals with time, commits and signatures, merge and head commits; open merge requests and their heads; the creator event of a tag; protected branches and tags, the squash option, the account's own access level, the group's 2FA setting where readable; people's public signing keys), a `GitLabServer` adapter using only Free endpoints (`commits/:sha/merge_requests`, `commits/:sha/signature`, `merge_requests/:iid/approvals`, `.../commits`, `.../versions`, `/events`, `protected_branches`, `protected_tags`, `members/all/:id`, `users/:id/keys`, `users/:id/gpg_keys`), `approval_state` read only when the server answers it (Premium), and a `FakeGitServer`; one injected HTTPS transport with the token from the secrets provider, TLS verification on, timeouts, paging limits, every answer validated with Pydantic;
  - a `post_note` call on its own transport with the note token only (P7), never with the scanner's;
  - the settings check of P5 as a pure function: what "at least P5" means, field by field; the service account exactly Reporter (`service_account_too_strong`);
  - the identity mapping of P6: username equality at first sight, pinned by GitLab user id; `identity_changed`; signature keys matched to mapped people's public keys; non-person accounts never map;
  - with stop point 2 met: the "Not verified" list of ADR 0027 checked on the user's test project, written down in the module's README with the GitLab version, and the answers recorded as fixtures (fictional demo data only, tokens and key material stripped).
- **Owns:** `packages/knots-sdk/src/knots/git_server.py` (new), `packages/knots-sdk/tests/git_server/` (new tests and fixtures), the knots-sdk README section. An HTTP client dependency is a contract change on `packages/knots-sdk/pyproject.toml`, pinned exactly.
- **Acceptance:**
  - [ ] adapter tests against recorded answers (or, without stop point 2, answers built from docs.gitlab.com, each with its page URL in the fixture): an approval, an approval before the last push, a self-approval, an approval by a signer, an unsigned and an unverified commit, an SSH and a GPG signature mapped to their person, a key that maps to nobody, a merge request with two signers, a merge commit named by `merge_commit_sha` and one that is not, a tag creator event, a renamed account, paging past the limit refused;
  - [ ] the settings check refuses each weakening of P5 by itself (push to `main` allowed, force push, tag protection missing or wider than `prod/*`, creation by Developers, squash allowed, the service account Developer or higher) (tests);
  - [ ] no test reaches the network (`make check` offline); no token appears in a log line or an exception (test); the note transport refuses to send with the scanner's token (test);
  - [ ] the "Not verified" list answered on the test project, or stop point 3 reported, or (without stop point 2) carried over to GP-090 by name; `make check`.

#### GP-022 Local mode: KNOTS as the Git server, imports, the editors' export

- **Builds on:** ADR 0027 P2, P6 (local), P9, P11, P14; ADR 0022's three-step rule; GP-020's tables.
- **Build:**
  - **recording:** every commit KNOTS writes to `main` (`config_editor` propose, `notebook_drafts` submit) gets its `content_commits` row and audit record in the same transaction as today's records; ADR 0022's order kept (reversible git change, then the database, then the worktree);
  - **imports:** `vs-content import` (new CLI of `vibesoar-api`, host only, database owner login, a signed checkpoint): fetches a named source's `main` into the volume and records each new commit with the operator and its claimed author; refuses a non-fast-forward;
  - **the local tag writer** in `knots.repository_writer`: an annotated tag `prod/<n>` with a given message, refused if the name exists; removal only of a tag it just wrote and that was never accepted; the `GitLabMergeRequestWriter` stub removed;
  - **remote mode in the editors:** propose and submit export a patch (`git format-patch` of the change, the person's `KNOTS-Proposal` or `Knots-Draft` trailer) instead of committing; the draft's branch and worktree stay in KNOTS;
  - **the demo reset:** `scripts/demo_reset.sh` imports the seed commits after the content fetch, then runs `vs-promotion adopt` once GP-023 provides it (until then the step is skipped and says so).
- **Owns:** `apps/api/src/vibesoar_api/config_editor/`, `apps/api/src/vibesoar_api/notebook_drafts/`, `apps/api/src/vibesoar_api/content_commits/` (new, with `cli.py`), `packages/knots-sdk/src/knots/repository_writer.py` and its tests, `apps/api/pyproject.toml` (the `vs-content` entry only), `scripts/demo_reset.sh` (the import and adopt steps only), their tests and READMEs.
- **e2e change needed:** none in local mode; the editors' export in remote mode is covered by GP-025's unit tests.
- **Acceptance:**
  - [ ] every editor commit has exactly one `content_commits` row naming the signed-in person; a failed database commit leaves git as before (as `test_commit_fails.py`);
  - [ ] a commit written into the volume by hand has no row (the sweep's input, tested in GP-023); an import records the operator and the claimed author, and refuses a rewritten history;
  - [ ] the tag writer refuses an existing name and a lightweight tag, and removes only its own unaccepted tag (tests on a scratch repository);
  - [ ] in remote mode neither editor writes `main` or any ref outside its draft branch (test); the exported patch applies with `git am` to the base commit;
  - [ ] on slot 1: `make demo-reset` in local mode, every seed commit recorded; `make check`.

#### GP-025 The web: Prepare release, the release history, the evidence

- **Builds on:** ADR 0027 P3, P4, P7, P9, P11, P13, P14; GP-020's contracts (generated client, zod schemas, MSW mocks).
- **Build:**
  - **remote mode:** "Prepare release" and "Prepare rollback" on the version pages of configuration (`apps/web/src/config/`), notebooks (`apps/web/src/capabilities/`) and the legacy connector and flow pages: pick scopes, the gate preview per scope, the tag name, the target commit, the manifest with a copy button, the link to GitLab's new-tag form; the release's state (`waiting for the tag`, `verifying`, `in PROD` with "loaded by n of n processes", `refused` with the reason's sentence);
  - **local mode:** Promote and Rollback as today, then the written tag and its manifest;
  - the release history (`apps/web/src/promotion/`): every release tag, its changes, its full state, per scope its history;
  - the Git evidence on version and evidence pages: merge requests with author, signers, approvers (which one was the owner), the impact note, the release tag and its promoter, or the local session and route;
  - banners: "PROD differs from Git" (unreconciled), a tampered or unrecorded tag, GitLab settings weaker than required, the service account too strong, GitLab unreachable (with the offline rollback where allowed), adoption pending, an identity to confirm; "Reconcile" for platform admins in local mode;
  - the editors in remote mode: "Download the patch" with the commands;
  - every refusal code of `PromotionRefusal` with a sentence in the catalogs; every new string through i18n;
  - `e2e/tests/22-promotion-git.spec.ts` (new, written here, proven in GP-090, local mode): `admin1` changes RBAC, `admin2` promotes, the page shows `prod/<n>` and its manifest; `admin1` promoting its own change is refused; `auditor1` reads the release history and the evidence.
- **Owns:** `apps/web/src/config/`, `apps/web/src/capabilities/` (the version, promotion and evidence views), the legacy connector and flow version views, `apps/web/src/promotion/` (new), `apps/web/src/i18n/` (the new keys), `e2e/tests/22-promotion-git.spec.ts` (new), their tests.
- **Acceptance:**
  - [ ] Vitest for each state, each banner, each refusal sentence, both modes (MSW);
  - [ ] API answers validated with the generated zod schemas; the manifest is shown as text, never rendered as HTML; links to GitLab only to the configured remote's origin;
  - [ ] i18n strings in the catalog; no `any`; `make check`.

### Wave P3

#### GP-023 Release tags for the configuration domains: the scanner, the routes, break-glass, adoption

- **Builds on:** ADR 0027 P1 to P14; GP-020, GP-021, GP-022.
- **Build:**
  - **the mode** from `VIBESOAR_CONTENT_REMOTE_URL` (unset: local), read at start; in remote mode the tokens from the secrets provider, the worker only;
  - **the scanner** (`vibesoar_worker.promotion`): the mirror; `vibesoar.promotion.scan` every 60 s (queue `promotion`, idempotency key the tag object id); the settings check; a scope registry that GP-024 and GP-026 extend; `verify_release` with the facts of either mode; on acceptance one transaction with an activation and its audit record (`git` block) per changed scope and the `release_tags` rows; on refusal one `promotion.release_refused` record; the impact notes of P7 on open merge requests;
  - **the API** (`vibesoar_api.promotion`): `GET /promotion/release-draft`, the release routes, `POST /promotion/reconcile`, the identity confirmation (two platform admins); config `promote-prod` and `rollback`: remote 409 `promotion_through_git`; local: gate, tag, `verify_release`, activation in one request (P9); before `prod/1` 409 `adoption_pending`;
  - **owner approval (D2):** the merge request approval counts when the recomputed impact equals the note's; otherwise `owner_approval_stale` and today's `approve-owner` decides, named in the manifest as `knotsApproval`;
  - **the sync** (`vibesoar_api.config`): author and contributors from `GitFacts`, `content_reviews` rows; commit e-mails stored, never deciding;
  - **the loaders** (`config_runtime/core/verify.py` and the worker's byte-identical copy): `not_promoted_through_git`; the hourly sweep: tags missing, moved, undecided or unrecorded, unrecorded commits (local), `promotion.tag_tampered`;
  - **break-glass and offline rollback** (P13): `vs-config activate` bounded to versions an accepted release named; the UI rollback while `git_unreachable` two scans in a row, marked `offline`; `unreconciled` until the `reconcile` release;
  - **adoption** (`vs-promotion`, new CLI): `check-server`, `adopt` (local: commits the baselines as an import, writes `prod/1`, a signed checkpoint; remote: `--print` the manifest and the baseline branch), `history --scope`, `reconcile` (local); a fresh installation adopts at first start in local mode;
  - **the demo:** `scripts/demo_config.py` leaves RBAC v2 in TEST, as today, after `prod/1`;
  - `docs/runbook.md`: the GitLab section (the settings of P5 for Free, the Premium additions, the Reporter account and its two tokens, TLS, 2FA and the IdP, promoters tag in the web UI, keys and tokens with expiry, GitLab's logs to the SIEM), sections 9 and 14 for release tags, adoption; the module READMEs.
- **Owns:** `apps/worker/src/vibesoar_worker/promotion/` (new; the config scopes and the registry), `apps/api/src/vibesoar_api/promotion/` (new, with `cli.py`), `apps/api/src/vibesoar_api/config/` (sync, routes, activation, cli), `apps/api/src/vibesoar_api/config_runtime/` and `apps/worker/src/vibesoar_worker/config/core/` (the load check and the sweep only), `apps/api/src/vibesoar_api/health.py` (`checks.promotion` only), `apps/api/pyproject.toml` (the `vs-promotion` entry only), `scripts/demo_config.py`, `docs/runbook.md` (the new section and sections 9, 14), their tests.
- **e2e change needed:** `13-config` shows the release tag after a promotion; GP-090 restores it.
- **Acceptance:**
  - [ ] with `FakeGitServer` and in local mode: each refusal of P8, P10, P11, P13 and P14 produces exactly its code and one audit record, and PROD is unchanged; a tag decided once is never decided again; a tag created between two scans is accepted by the next (injected clock);
  - [ ] the two keys: a valid tag on a version the gate refuses changes nothing; a gate-valid version without a tag changes nothing; an activation row inserted by SQL with a copied audit record is refused by the loader (scratch database);
  - [ ] GitLab Free gaps closed by KNOTS: a merge without approval, an author's own approval, an approval before the last push, an unsigned commit, each refused at the tag (tests);
  - [ ] break-glass and offline rollback: refused for a version no release named, and the offline rollback while GitLab answers; after either, every release but its `reconcile` is refused; a reconcile whose state differs from what runs is refused;
  - [ ] adoption: `prod/1` names what runs and makes no load (the loaders' version and `policyVersion` stay); a baseline without a commit is committed byte for byte and registers no version; an adopt tag that names anything else is refused;
  - [ ] every existing test in `apps/api/tests/config*`, `config_runtime` and the worker's config tests passes with its assertions unchanged;
  - [ ] on slot 1, local mode: RBAC v2 promoted by `admin2` as `prod/2`, every process loads it; `vs-config activate` back to v1, then "Reconcile"; with stop point 2 met, remote mode on the test project: `sbrunner` approves the merge request as owner, `admin2` creates the tag on GitLab, every process loads it within 70 s; `admin1`'s own tag is refused; GitLab unreachable: PROD runs, `/readyz` shows `git_unreachable`, the offline rollback works; `make check`.

### Wave P4

#### GP-024 Notebooks and the drafts through release tags

- **Builds on:** ADR 0027 P4, P7, P15; GP-023's scanner and routes; ADR 0021 section 6, ADR 0024 O3, NB-025.
- **Build:**
  - the notebook scopes in the registry (`notebooks/<capability>/<stem>`): `notebook_promotion_allowed` and `notebook_rollback_allowed` with `GitFacts`; flow kinds by `flow_versions` status, request kinds by `connector_activations`, both linked to `release_tag_changes`; the owner in force from today's resolver, never from the change;
  - the notebook `promote-prod` and `rollback` as GP-023's config routes;
  - the sync's identities for notebooks; a release's branch (NB-025): commits signed by `knots-release`, a person's merge request, the release account never an author; the NB-025 special case in `vibesoar_policy.notebooks` removed;
  - the drafts' deploy to TEST waits until the submitted commit is on `main` (local: recorded; remote: merged, `draft_not_merged`);
  - the load checks of request kinds (worker connectors, the API's `connector_runtime`) and the Gold kernel's version switch: `not_promoted_through_git`;
  - `vs-notebooks activate` bounded and reconciled as P13; the notebook baselines in `prod/1`; `scripts/demo_capabilities.py` after adoption (every capability on Gold).
- **Owns:** `apps/api/src/vibesoar_api/notebooks/`, `apps/api/src/vibesoar_api/connector_runtime/` (the load check only), `apps/worker/src/vibesoar_worker/promotion/scopes/notebooks.py` (new), `apps/worker/src/vibesoar_worker/connectors/` and `apps/worker/src/vibesoar_worker/kernels/` (the load check only), `packages/policy/src/vibesoar_policy/notebooks.py` (the NB-025 rule only), `scripts/demo_capabilities.py`, their tests and READMEs.
- **e2e change needed:** `18-capabilities` (owner approval and promotion of `bronze-defender-xdr` v2 and the Act change) shows the release tag; GP-090 restores it.
- **Acceptance:**
  - [ ] gate parity: for every value of `PromotionRefusal` and `ConnectorGateRefusal` that applies to notebooks, a test builds a notebook of a kind where it applies and gets that exact refusal (as NB-002's parity test);
  - [ ] an Act change without the owner in force's approval is refused at the tag; a `capability.yaml` that names a new owner in the same change does not approve itself; a release with a config scope and an Act scope needs both owners (tests);
  - [ ] a release signed by an unknown key, or opened by the release account, is refused;
  - [ ] every existing test of `notebooks`, `notebook_drafts`, `connector_runtime` and the worker passes with its assertions unchanged;
  - [ ] on slot 2: a Bronze request notebook and an Act notebook promoted through release tags, the canary round after each, `vs-notebooks activate` and its reconcile; `make check`.

#### GP-026 The legacy `connectors/` and `flows/` through release tags (D9)

- **Builds on:** ADR 0027 P15; GP-023's registry; NB-061's findings (`docs/history/notebooks/nb061-findings.md`).
- **Build:**
  - the scopes `connectors/<id>` and `flows/<id>` in the registry, gated by their existing gates (`vibesoar_api.connector_content.rules`, the flow gate); a flow id served by a notebook has only its notebook scope (a test over every moved flow);
  - `promoteConnectorVersionToProd`, `promoteFlowVersionToProd` and their rollbacks as GP-023's config routes; their sync's identities;
  - the shipped `connectors/` baseline (`ensure_baseline`, ND7) committed and named in `prod/1`; `VIBESOAR_CONNECTOR_SOURCE=content` stays a source switch, not a promotion, and reads the legacy scopes' PROD versions;
  - `vs-connectors activate` bounded and reconciled as P13;
  - the retirement step for NB-090: `vs-promotion retire --scope` (two platform admins, an audit record) after which a release may drop the scope from `state`; without it `scope_dropped`.
- **Owns:** `apps/api/src/vibesoar_api/connector_content/`, `apps/api/src/vibesoar_api/flows/`, `apps/worker/src/vibesoar_worker/promotion/scopes/legacy.py` (new), the `retire` command in `apps/api/src/vibesoar_api/promotion/cli.py`, their tests and READMEs.
- **Acceptance:**
  - [ ] every existing test of `connector_content`, `flows` and the move proofs (`test_equivalence.py`, `test_silver_equivalence.py`, `test_moved_notebooks.py`) passes with its assertions unchanged;
  - [ ] a legacy connector version promoted and rolled back through release tags; a flow id is never two scopes; a dropped scope without retirement is refused, with it accepted (tests);
  - [ ] on slot 2: the `content` source rollback after adoption reads the versions `prod/1` named; `make check`.

### Wave P5

#### GP-090 The run's proof, docs and security review

- **Build:**
  - on slot 3, local mode: live reset (imports, adoption), the full e2e suite (with `22-promotion-git`, and `13-config` and `18-capabilities` restored), `demo-play` 0 failed, `demo-showcase`, `vs-audit verify`, the sweep after a hand-written commit in the volume;
  - with stop point 2 met: the remote proof on the user's test project (GP-023's and GP-024's remote cases, the settings check, the impact note, drift and KNOTS's `approve-owner`), and GP-021's carried-over checks;
  - the security review of the new surface (the scanner, the mirror, the tokens, the note posting, the identity mapping and pinning, imports, the local tag writer, break-glass, offline rollback and reconciliation, adoption), with no open High or Medium;
  - `docs/threat-model.md`: section 20 "Promotion through a protected Git tag" with PG-T1 to PG-T9 and the review's findings; KT-N7 and NB-025's residual closed; CF-T9, CN-T18 and FT-T23 changed; FT-R9 kept Low with the GitLab MFA reasoning; FEATURES item 11 answered;
  - demo steps in `docs/customer-demos.md` and `docs/demo-script.md`: local mode (`admin1` proposes RBAC v2, `sbrunner` approves as owner, `admin2` promotes, `auditor1` answers "who put this into production and who approved it" with `git show prod/2` and KNOTS's evidence); the remote variant on GitLab, marked as needing the bank's server;
  - `e2e/operators/` after the changes;
  - `PROMOTION_SUMMARY.md`, with the ADR's "Not verified" list closed or carried over.
- **Owns:** `e2e/` (restoring the demo and the operators only), `docs/threat-model.md`, `docs/customer-demos.md`, `docs/demo-script.md`, `PROMOTION_SUMMARY.md`.
- **Acceptance:** the proof's results in the summary, local mode in full and remote mode as far as stop point 2 allowed; every finding fixed with a test or accepted as Low with a reason; the orchestrator asks the user before the user's stack, knots-test or knots-prod are adopted (stop point 4).

# ADR 0027: Promotion through a protected Git tag

- Status: Proposed (2026-11-15, revised 2026-11-16). Decisions D1 to D9 decided by the user 2026-11-16 (table at the end). Nothing is built before the user accepts this revision (`PROMOTION_BACKLOG.md`, stop point 1).
- Asked by: the user, 2026-11-07 ("PROD is a protected tag"), confirmed 2026-11-15: an auditor answers "who put this rule into production and who approved it" from Git, not by trusting KNOTS's database.
- Builds on: ADR 0011 (flows in git, four-eyes promotion), ADR 0015 (shadow, canaries, bounded rollback), ADR 0017 (configuration as versioned content, amendments of 2026-11-03 and 2026-11-14), ADR 0018 (connectors as content, K5 owner approval), ADR 0021 (one life cycle for every notebook), ADR 0022 (notebook editor and drafts), ADR 0024 (owner teams), ADR 0006 (signed audit checkpoints). NFR-01, NFR-03, NFR-05, NFR-06, NFR-08, NFR-09, NFR-12.
- Changes, once accepted: the promotion step of ADR 0011, 0017, 0018 and 0021 for every kind of content. The identity rule of ADR 0011 ("the author of a version is the commit's author"). NB-025's release rule. Threat model KT-N7, CF-T9, CN-T18, FT-T23.
- Does not change: what a version is, the hashes, the schema, guardrails and suites, TEST, shadow evaluation, the impact report, canaries, the loaders' checks, `degraded`, the emergency stops (source stop, capability switch, suppression kill switch), the evidence bundle's content (it gains a section), FT-R9 (accepted Low).

## Context

**Today promotion is database state.** For every kind of content the life cycle is the same:

- **Sync** reads the content repository (`knots.repository.ContentRepository`, `LocalGitRepository`) and registers commits as versions (`config_versions`, `flow_versions`, `connector_versions`).
- **Author and contributors** are the commit's author e-mail mapped to a KNOTS login (`knots.repository.author_login`, `VIBESOAR_FLOWS_AUTHOR_DOMAINS`).
- **Deploy to TEST, owner approval, promotion, rollback** are API routes in `vibesoar_api.config`, `notebooks`, `connector_content` and `flows` (`promoteConfigVersionToProd`, `promoteNotebookVersionToProd`, `promoteConnectorVersionToProd`, `promoteFlowVersionToProd`). The gate is code (`vibesoar_policy.config.gate.config_promotion_allowed`, `vibesoar_policy.notebooks.notebook_promotion_allowed`). Owner approvals are `approvals` rows bound to the compiled and impact hashes.
- **The switch** is one append-only row (`config_activations`, `connector_activations`) or the flow version's status, guarded by CHECK constraints (`promoter_not_author`, `promoter_not_contributor`, `promoter_not_deployer`).
- **Loading.** Every process polls the newest activation (at most every 5 s, `config_runtime.core.loader`), checks the compiled hash against the activation's audit record, then swaps. An hourly sweep recompiles the PROD commit from git.
- **Rollback** (one platform admin, from `degraded`, to the immediately previous PROD version) and **break-glass** (`vs-config`, `vs-notebooks`, `vs-connectors activate`: host, database owner login, two people, a signed checkpoint) write further rows. Migration 0045 lets an adopted version 1 start `in_prod`.

**What an auditor must trust today.** The audit trail is strong against later tampering (ADR 0006). The identity it records at the start is weak: whoever can write to the repository can commit as any admin (KT-N7, accepted for the demo only); CF-T9 and CN-T18 inherit that residual; a KNOTS release is recognised by a forgeable commit address (NB-025). FEATURES_BACKLOG item 11 deferred the answer to "the first customer's GitLab".

**The Git server.** The user installs GitLab on the homelab in the next days; the URL and a service account follow. It is the user's server, never part of the demo compose stack (GitLab needs far more than the 7 GB VMs have). A bank runs its own GitLab, signs people in through its IdP, and its internal audit and FINMA reviewers know how to read merge requests and tags.

**What GitLab Free enforces, and what it does not** (checked against docs.gitlab.com, 2026-11-16):

| Fact | Free | Source |
| --- | --- | --- |
| Protected branches: allowed to push / merge by role or "No one", force push off | yes | [protected branches](https://docs.gitlab.com/user/project/repository/branches/protected/) |
| Protected branches or tags allowed to specific users or groups | Premium | same; [protected tags](https://docs.gitlab.com/user/project/protected_tags/) |
| Protected tags: wildcard (`prod/*`), creation by role, "prevent update or deletion once created" | yes | [protected tags](https://docs.gitlab.com/user/project/protected_tags/) |
| A Maintainer in "Allowed to create" can still delete a protected tag (UI or API) | yes | same |
| Approvals exist, but "are optional and don't prevent merging without approval" | yes | [MR approvals](https://docs.gitlab.com/user/project/merge_requests/approvals/) |
| Required approvals, approval rules, prevent author approval, prevent approval by committers, remove approvals on push, code owner approval | Premium | same; [approval settings](https://docs.gitlab.com/user/project/merge_requests/approvals/settings/); protected branches |
| `GET .../merge_requests/:iid/approvals` (`approved_by[].user`, `approved_at`) and `POST .../approve` (with `sha`) | yes | [approvals API](https://docs.gitlab.com/api/merge_request_approvals/) |
| `GET .../merge_requests/:iid/approval_state` | Premium | same |
| Push rule "Reject unsigned commits" | Premium | [push rules](https://docs.gitlab.com/user/project/repository/push_rules/) |
| `GET .../repository/commits/:sha/signature` (`verification_status`, PGP, X.509, SSH; 404 when unsigned); `GET .../commits/:sha/merge_requests` | yes | [commits API](https://docs.gitlab.com/api/commits/) |
| MR fields `merge_commit_sha`, `squash_commit_sha`, `merge_user`, `sha` | yes | [merge requests API](https://docs.gitlab.com/api/merge_requests/) |
| `GET /projects/:id/events`, action `pushed`, `push_data.ref_type`; events older than 3 years are removed | yes | [events API](https://docs.gitlab.com/api/events/); retention stated in [17.6 docs](https://docs.gitlab.com/17.6/api/events/) |
| Reporter: view and pull code, comment on MRs; no push, no tag creation; approval only "if enabled for the project" | yes | [permissions](https://docs.gitlab.com/user/permissions/) |
| Group setting "All users in this group must set up two-factor authentication"; not enforced for sign-ins through an external provider; no second factor for Git over SSH (feature flag not ready for production) or for tokens | yes | [2FA](https://docs.gitlab.com/security/two_factor_authentication/) |

So on GitLab Free **KNOTS itself must enforce** four-eyes on merge requests, the author's exclusion and signed commits. A Premium or Ultimate server can enforce them as well; KNOTS checks the same either way and never relies on the server's tier.

## Decision

### P1 Two keys: Git authorises, KNOTS verifies

A version reaches PROD only when **both** hold:

1. **Git authorised it.** A release tag on the protected `main` names it, created by a person with the promoter role, and every change it contains reached `main` through a reviewed change.
2. **KNOTS verified it.** Every check of today's gate passes on exactly that commit, with the identities from the Git server's authenticated API (remote mode) or from KNOTS's own authenticated sessions (local mode).

Neither key alone changes PROD. A tag that KNOTS refuses changes nothing and is reported. There is no promotion without a tag: **there is no `database` route any more** (decision D8).

### P2 Always Git: two modes, one acceptance logic

Every installation promotes through release tags. Only where the facts come from differs:

| | Remote mode (GitLab) | Local mode (no remote) |
| --- | --- | --- |
| Configured by | `VIBESOAR_CONTENT_REMOTE_URL` and the project id; tokens from the secrets provider (NFR-08) | nothing; the default |
| The repository | GitLab's project; the `content-repo` volume becomes KNOTS's read-only mirror | the `content-repo` volume (`/var/lib/knots/content.git`), written only by KNOTS |
| Who writes `main` | people, through merge requests | KNOTS, as the authenticated person (the editors' submit, as today) |
| The change review (four-eyes) | an approval on the merge request | the promoter's `promote-prod` in KNOTS (today's routes) |
| Owner approval | on the merge request (D2), KNOTS's `approve-owner` after drift | KNOTS's `approve-owner`, as today |
| Who writes the release tag | the promoter, on GitLab, as themselves | KNOTS, after its four-eyes, naming the promoter |
| The promoter's identity | GitLab's project events | KNOTS's authenticated session |
| MFA at promotion | GitLab's (P16) | KNOTS's step-up at the activation of `platform_admin` (FT-R9) |

The remote/local setting says where facts are read. It is not a promotion-source switch: both modes run the same verification (P8) through one interface, `GitFacts`, and the same gate. Development, `make check` and the demo stack run local mode, offline (NFR-01). Remote mode is tested offline against a fake server and recorded GitLab answers, and proven live on the user's GitLab.

### P3 The release tag (decision D1)

- **One release tag for the whole content repository per promotion:** `prod/<sequence>`, annotated, for example `prod/42`. Lightweight tags are refused (`tag_not_annotated`).
- **The sequence** is higher than every `prod/*` tag KNOTS has seen. A refused tag uses up its number; the next one takes a higher number. Gaps from refused tags are allowed and recorded.
- **Immutable.** A release tag never moves and is never deleted. GitLab's tag protection stops updates and deletion by Git; a Maintainer can still delete through the UI or API, so KNOTS treats a moved or missing release tag as tampering (P11).
- **The tagger line is never trusted.** It is client metadata, like a commit author.
- **The manifest** is the tag's message: strict YAML, at most 128 KiB, read with the safe loader (`vibesoar_policy.config.yaml_safe`), validated with a Pydantic model (`ReleaseManifest`, a contract addition). KNOTS generates it on the "Prepare release" page; the promoter pastes it into the tag message.

```yaml
knotsRelease: 1
sequence: 42
kind: release              # release | rollback | adopt | reconcile
commit: 4f0c…              # 40 hex, equals the tag's target, on main
previous: {tag: prod/41, object: 9b1c…}
justification: "CHG-2026-1187: HR need-to-know for insider-risk, approved by the CISO office."
changes:                   # the scopes this release changes
  - scope: config/rbac
    from: 1
    to: 2
    commit: 4f0c…
    contentSha256: 9a1e…
    compiledSha256: c27b…
    impactSha256: 51d0…
    reviewedShadowIds: [7c2e…]
    restorePrevious: allowed
    ownerApproval: {mergeRequest: 118, approver: sbrunner}  # or {knotsApproval: <id>}; absent when none is needed
state:                     # every scope after this release: version, commit, compiled hash
  config/rbac: "2 4f0c… c27b…"
  config/sla: "1 77aa… 0d3e…"
  notebooks/detection/bronze-defender-endpoint: "3 a1b2… 5e6f…"
```

- `state` is the **full PROD state** after the release. An auditor reads the newest release tag and knows every scope's PROD version. `state` must equal the previous release's state with exactly the `changes` applied (`state_mismatch`); `previous` must be the newest accepted release (`release_base_stale`).
- The tag's target commit is the `main` commit the release was cut from. Each scope loads its own version's commit and hashes, as today. Files of an unchanged scope at the target commit may be newer than its PROD version; they do not run.
- Notebook scopes carry the hashes their gate binds (notebook, test, compiled definition, scenarios, manifest) under the same rule.

### P4 Many scopes, one tag

A scope stays KNOTS's unit of gating: `config/<domain>`, `notebooks/<capability>/<stem>`, and until NB-090 the legacy `connectors/<id>` and `flows/<id>` (P15). With one tag:

- **Gating per scope, accepted as a whole.** Each changed scope passes today's gate on its own. One refusal refuses the whole tag; nothing changes. The promoter cuts a smaller release (only the ready scopes in `changes`) and tags again.
- **Owners per capability.** Each changed scope that needs an owner approval (ADR 0017 C1, ADR 0018 K5, ADR 0024) carries its own, by a member of that scope's owner team in force. One owner never approves for another capability.
- **The promoter** must pass the four-eyes rules of **every** changed scope: not the author, a contributor, the deployer to TEST, a gainer or the owner who approved, of any of them.
- **Rollback per scope.** A rollback is a new release of kind `rollback` that changes exactly one scope back to its immediately previous PROD version (`rollback_mixed` otherwise); every other scope keeps its version in `state`. Today's rules hold: one platform admin, from `degraded` only, never past `restorePrevious: blocked`.
- **Concurrent releases.** Two promoters cutting releases at once: the second names a stale `previous` and is refused (`release_base_stale`); they cut again on the new state.

**What is lost against per-scope tags** (plainly):

- A broken notebook in a release blocks a configuration fix in the same release. The promoter must split the release by hand.
- `git tag -l 'prod/config/rbac/*'` no longer lists one scope's history. A scope's history is read from the manifests (KNOTS shows it; `vs-promotion history --scope` prints it from Git).
- Promoters conflict: a promoter who authored one scope cannot release a bundle that contains it.
- Promotions of unrelated scopes serialise on one sequence.
- An unreconciled break-glass in one scope blocks every scope's next release (P13).
- Every manifest repeats the whole state, so tags are larger.

What is kept: one immutable object per promotion, the bounded rollback of one scope, owners per capability, and one answer to "what ran in PROD at time T" (the newest accepted tag before T).

### P5 GitLab settings, and what KNOTS enforces itself (decision D7)

GitLab Free settings for the content project (the runbook lists them; KNOTS reads them on every scan, P10):

| Rule | Setting |
| --- | --- |
| `main` takes merge requests only | protected branch `main`: allowed to push "No one", allowed to merge Maintainers, force push off |
| Only promoters create release tags | protected tag `prod/*`, allowed to create: Maintainers; the project's Maintainers are exactly the platform admins with the promoter role |
| No squash | squash "Do not allow", so every reviewed commit keeps its own signature |
| People come from the bank's IdP | sign-in only through the IdP (OIDC; Keycloak in the demo), no sign-up, no password sign-in for the web or Git over HTTP |
| MFA | the group setting "All users in this group must set up two-factor authentication", and MFA at the IdP (P16) |
| KNOTS's account | one service account with the **Reporter** role only (P6) |

**KNOTS enforces at verification (P8), whatever the tier:** every commit of a changed scope reached `main` through a merged merge request; the merge request has an approval by an eligible person (an active platform admin or a member of the scope's owner team in force) who is neither its author nor a signer of its commits, given after the last push of its head; every non-merge commit is verified-signed by a mapped person; a merge commit is accepted only when the API names it as the merge request's `merge_commit_sha`.

**On Premium or Ultimate** the server can additionally enforce: required approvals, approval rules per path, prevent author and committer approval, remove approvals on push, code owner approval, "Reject unsigned commits", and protected tags allowed to a named group. The runbook recommends them; KNOTS reads `approval_state` when the server offers it and records it, but never decides on it.

### P6 Identity (decision D3)

**Remote mode.** Read with the service account's token, never from commit metadata:

- **Author:** the GitLab account that opened the merge request.
- **Contributors:** the merge request's author and every verified signer of its commits (`verification_status: verified`). `main` requires signed commits; KNOTS refuses unsigned or unverified ones (`unsigned_commit`). The signature API names a key, not a user, so KNOTS matches the key with the public signing keys of the mapped people (`GET /users/:id/keys`, `GET /users/:id/gpg_keys`). A key that matches nobody is `unmapped_identity`.
- **Approvers:** `approved_by` of the approvals API, with `approved_at`.
- **Promoter:** the author of the project event that created the tag (`pushed`, `push_data.ref_type: tag`).
- **Mapping to KNOTS users:** a GitLab user id maps to the KNOTS login with the same username, and the pair is pinned (`git_accounts`) at first sight. A later change (another id for the login, a renamed account) is `identity_changed` until two platform admins confirm it. Accounts that are not people (KNOTS's account, GitLab's own, a release account) never map. Commit e-mails are kept as data and never decide.
- **The service account** has the Reporter role: it reads code, merge requests, approvals, signatures and events, and it comments (P7). It cannot push, merge or create tags. KNOTS checks its own access level on every scan and refuses every tag while it is higher than Reporter (`service_account_too_strong`). Two tokens from the secrets provider: `read_api` and `read_repository` for the scanner and the mirror, and a separate token with `api` scope only for the impact notes (P7). KNOTS ignores any approval by a non-person account, so a Reporter approval, if ever enabled, counts for nothing.
- **A KNOTS release** (NB-025, origin `upgrade`): its commits are signed with the vendor's release key, registered to a `knots-release` account that is never a person. A platform admin opens the merge request, another person approves it. This replaces NB-025's forgery residual.

**Local mode.** KNOTS is the Git server, so its authenticated session is the identity:

- **Author:** the signed-in person whose editor submit KNOTS committed (today's commits by `config_editor` and `notebook_drafts`). Each commit KNOTS writes is recorded in `content_commits` with the person, the route and its audit record id.
- **Imports:** `vs-content import` (host CLI, database owner login, like break-glass) records commits that arrive from outside, for example the demo reset's seed. The operator is recorded; the commit's claimed author counts as author **and** contributor, never as a reviewer.
- **Any other commit** on `main` (written into the volume by hand) is `commit_not_recorded`: a release containing it is refused. The commit e-mail never decides. This is what closes KT-N7 in local mode: a forged commit can be written, but it cannot reach PROD.
- **Promoter:** the session that called `promote-prod`.

### P7 Owner approval on the merge request (decision D2)

- The worker scans open merge requests into `main` every 60 s. For each head commit that changes a scope needing an owner approval, it computes the impact report on that head and posts **one note** on the merge request: the scope, the counts, the `impactSha256`, the head commit, and a link to the full report in KNOTS. The note carries no personal data beyond logins, never a `cid` field (NFR-07); the full report stays behind KNOTS's authorization.
- The owner approves the merge request in GitLab. The approval counts when the approver is a member of the scope's owner team in force (ADR 0024 O3, KNOTS's resolver, never the change's own `capability.yaml` or `CODEOWNERS`), is neither its author nor a signer, and approved after KNOTS's note for the merged head.
- **Drift.** At release KNOTS recomputes the impact on the version. If it differs from the hash in the note (PROD moved, people moved), the approval is `owner_approval_stale`; the owner approves again through KNOTS's existing hash-bound `approve-owner`, and the manifest names that approval (`knotsApproval`). CF-T15's hash binding holds in both paths.
- Local mode keeps `approve-owner` only, as today.

### P8 Verification of a release tag

The same function (`vibesoar_policy.promotion.verify_release` over `GitFacts`) runs in both modes, in this order, and stops at the first refusal:

1. annotated, named `prod/<n>`, `n` higher than every tag seen (`tag_not_annotated`, `sequence_not_higher`);
2. the manifest is valid; `commit` is the tag's target; `previous` is the newest accepted release; `state` is the previous state with `changes` applied (`manifest_invalid`, `release_base_stale`, `state_mismatch`);
3. the target and every changed version's commit are reachable from `main` (`commit_not_on_main`);
4. an unreconciled break-glass or offline rollback refuses everything but its `reconcile` tag (`unreconciled_break_glass`);
5. per changed scope, every commit touching it since its previous PROD commit: remote: a merged merge request with a valid approval and signed commits (`no_merge_request`, `merge_request_unapproved`, `self_approval`, `approval_stale`, `unsigned_commit`); local: recorded by KNOTS (`commit_not_recorded`);
6. every identity maps (`unmapped_identity`, `identity_changed`);
7. the tag creator is an active `platform_admin` with the promoter role (`promoter_not_allowed`);
8. the files at each version's commit hash to its hashes (`hash_mismatch`);
9. **today's gate per changed scope, unchanged**, with `GitFacts` in place of the database's author, contributor, reviewer and promoter facts: `config_promotion_allowed`, `notebook_promotion_allowed`, the connector and flow gates, their rollback gates, and the cross-domain check (`sla_exceeds_reporting_clock`). Every existing refusal code keeps its meaning.

Then, in one transaction: one activation (or flow status change) per changed scope, each with its audit record as today (`config.promoted_to_prod`, `notebook.promoted_to_prod`, ...) carrying a `git` block (tag, tag object, commit, merge requests, approvers, signers, promoter, the event id and time), and the `release_tags` row. No activity entry (BD-001). A refusal writes one `promotion.release_refused` record.

### P9 Promote, rollback and authoring in each mode (decision D5)

**Remote mode.** No promotion intent:

- The version page's **Promote** becomes **Prepare release**: the signed-in platform admin picks the scopes; KNOTS shows the gate preview per scope for them as promoter (as `GET .../promotion-gate` today) and, if every check passes, the tag name, the target commit, the manifest with a copy button and a link to GitLab's new-tag form. Nothing is stored; it is a read.
- The promoter creates the tag on GitLab as themselves. **Any valid tag by a promoter is accepted**; KNOTS holds no credential that can create a tag or move `main`.
- `promote-prod` and `rollback` answer 409 `promotion_through_git`. "Prepare rollback" works the same way.
- **Authoring.** The service account cannot push, and D3 needs the person's own signature, which KNOTS cannot make. So in remote mode the matrix editor and the notebook drafts stop at **export**: a patch the person applies, signs and pushes as themselves (`git am -S`), then opens the merge request. The drafts keep their branch and worktree inside KNOTS (ADR 0022); only the commit to `main` moves to the person.

**Local mode.** Today's routes, now writing tags:

- `promote-prod` (another platform admin than the author, the contributors and the deployer; the owner approval where needed) runs the gate, writes the annotated tag `prod/<n>` with the generated manifest in the content repository, then runs P8 on it in the same request and activates. If the database transaction fails, KNOTS removes the tag it just wrote (it was never accepted); the sweep reports any leftover as `tag_unrecorded`.
- `rollback` writes a `rollback` release the same way. Each local promotion changes one scope; the manifest format is the same.
- The editors commit to `main` as today, recorded in `content_commits`.

### P10 How KNOTS notices a tag (decision D4)

- **Poll only, every 60 s.** No webhook. One idempotent worker task, `vibesoar.promotion.scan` (Procrastinate, queue `promotion`, idempotency key `<tag object id>`, NFR-12): fetch `main`, `refs/tags/prod/*` and the open merge requests' heads into the mirror over HTTPS (NFR-09), find undecided release tags, verify them (P8), post owner-approval notes (P7). A tag already decided is skipped. Latency: at most 60 s plus today's 5 s load.
- **The server's settings are read on every scan** (protected branches and tags, squash option, the service account's access level, the group's 2FA setting where the API shows it). Weaker settings than P5 refuse every tag (`git_server_unprotected`, `service_account_too_strong`), mark `/readyz` `checks.promotion` degraded and write one audit record per change of state.
- **The API and the loaders never call GitLab on a request.** They read the database.
- **GitLab down:** no new release (fail closed). PROD keeps running from the database's compiled values. `/readyz` stays 200 with `checks.promotion: git_unreachable`. Only promotion degrades (NFR-12).
- **Local mode** runs the same scan against the volume, for the sweep (P11) only.

### P11 Loading, and tampering after the fact

- **Loaders** keep their checks and also refuse a `promote` or `rollback` activation whose audit record carries no `git` block (`not_promoted_through_git`). A row written by SQL alone never loads. `break_glass` and offline rollback activations load as today (P13).
- **The integrity sweep** (hourly) compares `refs/tags/prod/*` with `release_tags`: a release tag missing or moved, or a tag undecided after an hour, is `promotion.tag_tampered` (one audit record, `/readyz` degraded, a banner for platform admins and auditors). In local mode it also reports commits on `main` not in `content_commits` and tags KNOTS did not write. The sweep never changes PROD; a person decides.

### P12 Tables (one migration, `0047`; `0046_outbox_system_login_path` is the newest on `main`)

- `release_tags`: sequence, tag name, tag object id, commit, kind, manifest and its SHA-256, promoter (GitLab account and KNOTS user, or the session), the event id and time, seen at, status (`accepted`, `refused`, `tampered`), refusal. Unique sequence among accepted rows. Content columns insert-only; status moves only `accepted` → `tampered` (trigger).
- `release_tag_changes`: per changed scope: release, scope, from and to, the subject (`config_version`, `connector_version`, `flow_version` and its id), the activation it made or names, the owner approval (merge request approval or `approvals` id). Insert-only.
- `content_reviews` (remote): per merge request: iid, author, merge user and time, merge commit, approvals (account, time), signers, when KNOTS read them, the impact notes posted.
- `content_commits` (local): commit, person or importing operator, claimed author, route, audit record id. Insert-only.
- `git_accounts`: KNOTS login, GitLab user id and username, first seen, confirmations. Insert-only except a confirmed change.
- `config_activations` and `connector_activations` gain a nullable `release_tag_id`.
- Existing triggers and CHECK constraints stay (`promoter_not_author`, `prod_names_promoter`, 0045's rules). `app_rw` may insert into the new tables; it cannot write the audit trail, which the loaders check (CF-T7).

### P13 Break-glass, offline rollback and reconciliation (decision D6)

- **Break-glass CLIs** (`vs-config`, `vs-notebooks`, `vs-connectors activate`) keep their rules: host, database owner login, two people in the break-glass log, a signed checkpoint at once.
- **One-click UI rollback while GitLab is unreachable** (remote mode): today's rollback (one platform admin, from `degraded`, to the immediately previous PROD version, never past `restorePrevious: blocked`), allowed only while `checks.promotion` has been `git_unreachable` for two scans in a row. It writes a `rollback` activation marked `offline` with its audit record.
- **Both are bounded** to versions an accepted release tag (`release`, `rollback` or `adopt`) named before, that still pass today's guardrails and pinned cases. A version that never reached PROD through Git cannot be forced into PROD.
- **Reconcile.** Until a `reconcile` release names the break-glass or offline activation ids, every scope shows "PROD differs from Git", `/readyz` reports `checks.promotion: unreconciled`, and **no other release tag is accepted**. The reconcile release needs no new approval: it records what happened under the emergency procedure; KNOTS verifies that its `state` equals what runs. Remote: a platform admin creates it on GitLab; local: KNOTS writes it from "Reconcile" in the UI or `vs-promotion reconcile`. Internal audit reviews the break-glass log, the `*.break_glass` or offline record and the reconcile tag together.
- **Emergency stops are not promotions.** Source stop, capability switch to `legacy`, `VIBESOAR_CONNECTOR_SOURCE=content`, the suppression kill switch and `mark-degraded` work without Git.

### P14 Adoption and existing installations (decision D8)

- **The current database PROD versions become `prod/1`, kind `adopt`.** Its `state` lists every scope's PROD version now: version, commit, compiled hash, the activation id. It creates no activation; it links the existing ones. One audit record `promotion.adopted` with the manifest's hash and a signed checkpoint (FT-R11's rule for `adopt`).
- **Baselines without a commit** (`origin = 'baseline'`, the shipped notebooks and connector definitions): their shipped files are committed byte for byte first (today's `baselineCommits` rule: such a commit is version 1 in Git; KNOTS verifies the files compile to exactly the active compiled hash).
- **Local mode:** `vs-promotion adopt` (host, database owner login) commits the baselines as `knots` (recorded as an import) and writes `prod/1`. A fresh installation does the same at its first start, after today's baseline activation.
- **Remote mode:** an existing installation pushes its content history to GitLab once (commits before `prod/1` are not verified: they are history). `vs-promotion adopt --print` prints the manifest; baselines go in through a branch and an approved merge request; a platform admin creates `prod/1`. KNOTS accepts it only if `state` equals exactly what runs (`adopt_not_current`).
- **Before `prod/1`** no release but `adopt` is accepted, the promote routes answer 409 `adoption_pending`, `/readyz` reports it, and break-glass keeps today's bounds.
- **History stays where it is.** Earlier promotions remain in the activation tables and the audit chain (ADR 0006). They are not re-created in Git: an identity cannot be authenticated after the fact. The evidence bundle says per version which route promoted it.

### P15 Scope: everything (decision D9)

All content moves: configuration domains, notebooks (Bronze, Bronze requests, Silver, Gold, Decide, Enrich, Act), and the legacy `connectors/<id>` and `flows/<id>`. Until NB-090 removes the legacy folders (NB-061's findings: `connectors/` is the base of the `notebooks` source, ND7, and of the `content` rollback; `flows/` holds the legacy life cycle tests and the move proofs):

- they are scopes of the release like any other, gated by their existing gates; `promoteConnectorVersionToProd`, `promoteFlowVersionToProd` and their rollbacks behave as the other routes (P9);
- a flow id served by a notebook has only its notebook scope; `flows/<id>` exists only for a flow still served from `flows/`;
- the shipped `connectors/` baseline is part of `prod/1` (P14);
- NB-090 retires them: a release may drop a scope from `state` only when KNOTS marks it retired (`scope_dropped` otherwise). Layer backends (ADR 0019) and suppressions (ADR 0025, operational records) are not content and stay out.

### P16 MFA at promotion (decision D5, NFR-03)

- **Remote mode:** MFA at promotion is GitLab's. People sign in to GitLab through the bank's IdP with MFA (Keycloak's `acr` in the demo); GitLab does not enforce its own 2FA for external-provider sign-ins, so the IdP's MFA is the control; the group's 2FA setting covers any account that is not federated. A tag pushed over SSH or with a personal access token carries **no second factor at that moment**.
- **Consequence for NFR-03:** the step-up for privileged actions is met at sign-in, not per promotion. KNOTS adds none (no intent). **FT-R9 stays accepted Low**, with the same reasons: a promotion is never one person's (author, signers, approver and promoter differ; the gate still decides), so a stolen promoter credential alone cannot bring its own change to PROD.
- **Local mode:** as today: the step-up at the activation of `platform_admin` (5 minutes, at most 4 hours, 15 minutes idle).

### P17 Threat model (proposed rows, section 20)

| Row | Change |
| --- | --- |
| KT-N7 | **Closed.** Remote: identities from GitLab's API, verified signatures. Local: only commits KNOTS wrote as a session or imported on the host count (`commit_not_recorded`) |
| CF-T9, CN-T18 | Residual moves from KT-N7 to: protected `main` and tags stop a rewrite; the sweep detects a moved or deleted tag; the hashes still decide what runs |
| NB-025 | Closed: a release is signed by the vendor key and enters through a person's merge request |
| FT-T23 | Remote: MFA at promotion is GitLab's sign-in (P16); FT-R9 unchanged |
| PG-T1 | A promoter tags their own change: GitLab allows it; KNOTS refuses it (`own_contribution`), audited and shown |
| PG-T2 | GitLab Free merges without approval or with an author's approval: KNOTS refuses at the tag (`merge_request_unapproved`, `self_approval`) |
| PG-T3 | A server administrator weakens settings, deletes or moves a tag, or acts as a person: settings read on every scan; the sweep; KNOTS's verified facts are in its hash-chained audit trail. Residual: an administrator impersonating a person at promotion. The bank keeps GitLab administrators apart from KNOTS's platform admins and sends GitLab's logs to the SIEM |
| PG-T4 | GitLab down during an incident: break-glass and offline rollback, bounded and reconciled (P13) |
| PG-T5 | KNOTS's token stolen: Reporter only; it can read and comment, never push, merge, tag or count as an approver |
| PG-T6 | An account named like a KNOTS user: pinned id mapping, `identity_changed` needs two admins; sign-in only through the IdP |
| PG-T7 | **A tag created with a stolen SSH key, token or session, without MFA at that moment** (P16): KNOTS still requires a non-author promoter and a passing gate; runbook: keys and tokens expire, promoters tag in the web UI, GitLab's logs to the SIEM. Accepted Low with FT-R9 |
| PG-T8 | GitLab's events are removed after 3 years: KNOTS copies every fact it decided on into its audit record at the time (NFR-06, 10 years) |
| PG-T9 | Local mode: someone writes the volume: unrecorded commits and tags never promote and are reported by the sweep |

## Consequences

- An auditor answers "who put this into production and who approved it" with `git show prod/42` and the linked merge requests: author, signers, approvers, the owner's approval, the promoter, the full PROD state and the justification. KNOTS's evidence bundle shows the same facts as verified at the time, and what Git cannot know (TEST, shadow, impact, guardrails, suites).
- Four-eyes in remote mode happens twice and earlier: on the merge request, before TEST, and at the release. In local mode it stays at promotion, as today, now recorded in Git.
- KT-N7 and NB-025's residual are closed in both modes. There is one acceptance logic and no database route.
- On GitLab Free, KNOTS, not GitLab, enforces approvals and signatures. The bank sees a merge button that works without approval; KNOTS refuses the release afterwards. Premium closes that gap at the server.
- Remote authoring needs the person's Git client and signing key; KNOTS's editors export patches.
- Promoters in remote mode need a GitLab Maintainer role; KNOTS checks they are platform admins.
- One release tag bundles scopes: a bad scope blocks its release (P4).
- The demo stays offline and local; GitLab is the user's server and never in the compose stack.

## Options considered

- **One tag per promotion and per scope (`prod/<scope>/<n>`).** Matched KNOTS's unit of gating more closely; the user chose one release tag (D1 b).
- **A moving protected tag per scope.** Rejected: a moved tag is a force update and the history lives only in the server's log.
- **A protected `prod` branch.** Rejected: the user asked for a tag; a branch moves.
- **KNOTS creates the tag with a service account (remote).** Rejected: Git would say "KNOTS" for every promotion. In local mode KNOTS is the server and writes it, naming the session.
- **A promotion intent with step-up in KNOTS, or a delegated token** (D5 a, b). Not chosen: the user accepted GitLab's MFA (D5 c).
- **A webhook as a wake-up** (D4 b). Not chosen: polling keeps KNOTS without an inbound route.
- **A `database` route next to Git** (`VIBESOAR_PROMOTION_SOURCE`). Not chosen (D8): two rules per installation are harder for an auditor to state.
- **Gitea (MIT) or Forgejo (GPL-3.0-or-later since v9.0) in the demo stack.** Both enforce approvals and signed commits in their free product and are small. Not chosen (D7): the first customer runs GitLab and the user provides one.
- **The Git server alone decides.** Rejected: it cannot check hashes, guardrails, suites, shadow, impact or the owner in force.

## Decisions (decided by the user 2026-11-16)

| | Decision |
| --- | --- |
| D1 | (b) One release tag `prod/<sequence>` for the whole content repository per promotion (P3, P4) |
| D2 | (b) Owner approval on the merge request; KNOTS posts its impact note; drift → `owner_approval_stale`, then KNOTS's `approve-owner` (P7) |
| D3 | (a) Author plus every verified signer; `main` requires signed commits, enforced by KNOTS (P5, P6) |
| D4 | (a) Poll only, every 60 s (P10) |
| D5 | (c) No intent; any valid tag by a promoter; MFA is GitLab's; FT-R9 stays (P9, P16) |
| D6 | (b) Break-glass CLIs plus the offline UI rollback, bounded, `reconcile` before the next tag (P13) |
| D7 | GitLab, the user's homelab server, never in the demo stack; KNOTS enforces what Free does not (P5) |
| D8 | Always Git; local mode with KNOTS as the server; no `database` route; `prod/1` adopts today's PROD (P2, P14) |
| D9 | (c) Everything, legacy `connectors/` and `flows/` until NB-090 (P15) |

## Not verified in this draft (to check in GP-021 on the user's GitLab)

- That a tag created by push, web form or API appears in `GET /projects/:id/events` as `pushed` with `push_data.ref_type: tag` and the creator as author. The events page shows only a branch example. If not, the promoter's identity needs another source (stop point 3).
- The 3-year event retention is stated only in the 17.6 docs; the current page links elsewhere.
- That GitLab Free lets the author approve their own merge request, and keeps approvals after new commits (the settings that change both are Premium). KNOTS refuses either way; "approved after the last push" needs the push time of the head (the merge request versions endpoint), not read here.
- That `GET /users/:id/keys` and `/gpg_keys` return every person's signing keys to a Reporter token, so a signature's key maps to its user.
- That a Reporter token can read protected branches and tags, the squash option, its own membership and the group's 2FA setting; and that `identities` (federation) is admin-only, which is why P6 pins ids instead.
- Whether GitLab limits an annotated tag's message size (the manifest's 128 KiB cap) and whether its new-tag form accepts a prefilled message by URL.
- How GitLab reports commits made in its web UI (signed with an instance key on self-managed only if configured). Until checked they are refused as not signed by a person.
- `GET .../merge_requests/:iid/commits` after a merge, and `refs/merge-requests/<iid>/head` for the impact notes.

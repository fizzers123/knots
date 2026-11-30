# Matrix editor proposals (`vibesoar_api.config_editor`, CF-031)

The second way to author access rules ([ADR 0017](../../../../../docs/adr/0017-configuration-as-versioned-content-rbac-first.md), decision C2): a platform admin edits a cell of the role × action matrix, a per-type read, an approval step or a team in the UI's forms (`apps/web/src/config/editor/`), the forms write the same YAML a person would commit, and **Propose** commits it as that admin and syncs it. The version then goes through the normal life cycle of `vibesoar_api.config` (CF-020): TEST with a justification, owner approval, promotion by a second admin. A proposal never deploys or promotes.

## The switch

`VIBESOAR_CONFIG_UI_EDITOR` (`settings.py`), read only here:

| Value | Effect |
| --- | --- |
| `off` (default) | `POST /config/{domain}/proposals` answers **404** to everyone, before authentication. The process holds no writer and never imports `knots.repository_writer` (`writer.install`); tests prove it in a fresh process. |
| `local` | Commits to the flows repository (`VIBESOAR_FLOWS_REPOSITORY`, `_BRANCH`, C10) with `knots.repository_writer.LocalGitWriter`. |

Any other value fails the start. A GitLab repository would use `GitLabMergeRequestWriter` (a branch and a merge request; the version is registered when it is merged and synced); it is a stub without a transport, so it is not a switch value yet. `VIBESOAR_CONFIG_PROPOSALS_PER_MINUTE` (default 6) limits proposals per person (429).

The API container must be able to write the repository for `local` (the compose stacks mount it read-only today): see the CF-031 report, "Contract change needed".

## The route

`POST /api/v1/config/{domain}/proposals` (contract `proposeConfigChange`), body `ConfigProposal`: the base commit the documents were loaded from, the changed documents as whole YAML texts (only `config/<domain>/<document>.yaml` of the domain's own documents, never the access suite), and a commit message (10 to 500 characters, one paragraph).

1. **Who.** The pipeline's `config.sync` rule (G17): `platform_admin` only; everyone else 403.
2. **Base.** Another branch head is 409 `stale_base` with `details.headCommitSha`. Unchanged documents are 409 `no_change`; another path 422 `not_a_document`.
3. **Validation first**, exactly the sync's (`config.validation.validate`) on the domain's files at the base with the proposed documents in place: schema, compile with its guardrails, the guardrail sweep, the access suite against PROD's. A failure answers `outcome: refused` with the checks (schema paths, case ids, reason codes, guardrails) and **writes nothing to the repository**.
4. **Commit** (`local.py`): author `<login>@<first VIBESOAR_FLOWS_AUTHOR_DOMAINS domain>` with the person's display name, committer `knots-api`, a `KNOTS-Proposal: <id>` trailer, git plumbing only, compare-and-swap on the branch.
5. **Sync** (`config.service.sync`) in the same transaction, under the sync's advisory lock taken before the base check: the answer carries the sync result and the version the commit became (`validated`).

## Audit

Exactly **one** `config.change_proposed` record per proposal (aggregate `config_domain`), refused or written: proposal id, base and new commit, author, the documents' paths and SHA-256 (never their text), the content hash, the compiled hash, the commit message, the outcome and, for a refusal, the first 20 failures (paths and case ids). No activity entry (no work item, BD-001). A committed proposal is followed by the sync's own `config.versions_synced`, as any sync. Requests refused with 403, 404, 409, 422 or 429 write nothing.

The route commits its transaction before it answers (FT-002), so the page's refetch finds the new version. Residual: the commit is written before the transaction commits. If the sync or the commit then fails (the repository becomes unreadable, the database refuses the commit), the transaction and its audit record roll back while the commit stays on the branch; it is an ordinary commit by the admin with the proposal trailer, and the next sync registers it like any other.

## For the issues that build on this

- **CF-040** (security review, e2e): the writer's boundary is `knots.repository_writer` (paths, symlinks, identities, compare-and-swap); the switch proof is `tests/config_editor/test_switch.py`. On a stack, set `VIBESOAR_CONFIG_UI_EDITOR=local` and mount the repository writable for the API.
- **Web**: `apps/web/src/config/editor/` calls the route through the generated client and validates the answer with `schemas.ProposeConfigChangeResponse`.

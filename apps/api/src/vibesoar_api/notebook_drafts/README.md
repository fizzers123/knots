# Draft workspaces of the notebook editor (`vibesoar_api.notebook_drafts`)

NB-074, [ADR 0022](../../../../../docs/adr/0022-notebook-editor-with-claude.md) E3, and the editor's access check for NB-073 (E1). The editor (code-server, `infra/editor/`) never touches TEST or PROD: it edits a **draft**, and only the draft's person, through KNOTS, turns it into a version. From there every gate of the notebook's kind applies unchanged (`docs/history/notebooks/NOTEBOOKS_BACKLOG.md` section 5).

## What a draft is

Plain git in the content repository (`VIBESOAR_FLOWS_REPOSITORY`), no table:

- the branch `draft/<user>/<capability>-<date>`, at the content branch's commit it started from;
- a worktree of it at `<VIBESOAR_NOTEBOOK_DRAFTS_DIR>/<user>/<capability>-<date>` with only `capabilities/<capability>/` checked out (the notebooks, their tests, scenarios and fixtures). The editor opens `<user>/<capability>-<date>/capabilities/<capability>` of its drafts volume (`NotebookDraft.workspace`);
- after a submit, the branch points at the submit's commit, which carries the trailer `Knots-Draft: <branch>`.

One draft per person and capability. A later promotion redesign around git (PROD as a protected tag) keeps drafts as they are: branches and one commit each.

## Routes

Tag `notebook-drafts` (paths from the contract, under `/capabilities/{capabilityId}/notebooks/{notebookStem}`) and `editor`.

| Route | Who | Audit (one outbox event each) |
| --- | --- | --- |
| `GET /editor/access` | `notebook.deploy` (platform admins); 403 for every other role, 401 without a session | none per call (below); with the `ai-assistant` switch on, one per Claude session report (NB-075) |
| `GET .../drafts` | readers (`notebook.read`: platform admins, SOC leads, auditors), read only; the editor folder only for the caller's own open draft; `[]` without a drafts folder | — |
| `POST .../draft` | `notebook.deploy`: creates or reopens the caller's draft | `notebook.draft_opened` (`reopened`) |
| `POST .../draft/submit` | the draft's person | open draft: `notebook.versions_synced` (the sync's) and `notebook.draft_submitted` with the justification; submitted draft: `notebook.deployed_to_test` (the deploy's) |
| `POST .../draft/discard` | the draft's person | `notebook.draft_discarded` |

Submit and discard name the head commit and the content hash they were shown (`stale_draft` otherwise). Mutations are rate limited per person (`VIBESOAR_NOTEBOOK_DRAFTS_MUTATIONS_PER_MINUTE`, 20). Saving in the editor writes the worktree only and is not audited: it changes nothing that runs.

**Audit and activity.** Each step writes one audit record (one outbox event, aggregate `notebook`, id `<capability>/<stem>`, ids, hashes, file paths and reason codes, never content). As for every notebook life-cycle step (BD-001), there is no activity entry: activity entries belong to work items, and the activity consumer writes none for an event without one. ADR 0022 E3 asks for "one activity entry on the notebook"; that needs a notebook activity feed, which does not exist yet (see the report of NB-074).

**Whether the editor runs (FT-001).** `GET /editor/access` also answers `enabled`: the install's `KNOTS_EDITOR` switch, which the compose file passes as `VIBESOAR_NOTEBOOK_DRAFTS_EDITOR` (`off` by default, like the compose profile `editor`). The API reads the setting and never probes `/editor/`. With the editor off, the edit page keeps drafts working (open, submit, discard) and shows, in place of the editor, that it is off and how to turn it on (`KNOTS_EDITOR=on`, `docs/homelab.md` section 7). nginx looks at the status only, so the guard answers 200 or 403 the same way with the editor on or off.

**`GET /editor/access` writes no audit record.** nginx's `auth_request` calls it on every editor request (scripts, images, websockets), so a record per call would only bury what matters. It reads no business data and changes nothing; the editor session is audited where it acts: opening, submitting and discarding a draft, and every step after.

## Submit

**First call** (an open draft): the saved files are read without trusting the worktree (below) and become **one commit of the person** on the content branch: parent the branch's head, tree that head's with the draft's changes, author and committer `<login>@<first VIBESOAR_FLOWS_AUTHOR_DOMAINS>` (the sync maps it back to the person), trailers `Knots-Draft` and, when the person says so, `Assisted-by: Claude`. Refused before anything is written, all 409:

| Reason | When |
| --- | --- |
| `stale_draft` | the head commit or the saved files differ from what was shown |
| `draft_unchanged`, `draft_empty` | nothing changed; the folder is gone |
| `draft_invalid` | a link, a special file, a name that is not a content path, more than 1000 files or 8 MiB (`details.problems`: reason codes with counts) |
| `draft_diverged`, `draft_conflict` | the draft's head is not on the content branch; the branch changed one of the same files since (`details.paths`). Other files changed meanwhile are kept |

**A draft opened before FT-012's move** holds the flat layout of its head. The submit puts each of its changes where the content branch has the file now: a file the branch only renamed since (git's exact rename, `ContentGit.renames`) takes its new path, a new notebook at the flat path goes into its kind's folder (`service.follow_moves`); pure renames are no conflict. A file the branch renamed and changed stays a `draft_conflict` (`tests/notebook_drafts/test_old_draft.py`).
| `draft_refused` | the sync's own rules (NB-011, NB-010) on the content branch with the draft applied refuse something they do not refuse already (`details.refused`, the sync's reason codes) |
| `sync_running`, `content_moved` | a sync runs; the branch moved during the submit |

Then the real sync (`vibesoar_api.notebooks.sync.sync`) registers the versions and queues their tests. If it refuses, the content branch and the draft branch are put back. The worktree is removed: a submitted draft is frozen, and the answer lists its versions.

**Second call** (a submitted draft, once the worker's tests passed): the notebook's version at the submit's commit goes to TEST through `NotebookDeploy` (`vibesoar_api.notebooks.lifecycle.deploy`) with the person's justification. Its refusals are the deploy route's (`test_insufficient`, `not_validated`, ...); `notebook_unchanged` when the draft did not change this notebook. The branch is removed; the answer's state is `in_test`. Other notebooks the same commit changed are deployed from their own page.

**Never by itself.** Opening, saving, listing and the worker's results never deploy a draft; only the person's second submit does, and only another platform admin promotes. The person who submitted is the author of every version the commit made; an `Assisted-by: Claude` trailer changes nothing about four-eyes (`tests/notebook_drafts/test_submit.py` runs the gate on a draft with and without it, and on the same change committed directly: the same checks, the same refusals).

Discarding an open draft removes its worktree and branch; a submitted one only its branch (its commit and versions stay, as any version).

## Git and the database never disagree (FT-002)

Every step commits its transaction itself, before it answers (the edit page refetches at once, BD-015), and orders its git changes around that commit (`service.py`, module docstring):

1. **The reversible git changes first**: the draft branch created (open), the commit on the content branch and the draft branch moved to it (submit; the sync reads the content branch, so the database cannot decide first), the draft branch removed (second submit, discard). Each is a ref change checked against its old value.
2. **Then the database decides**: the audit event, the versions, the deploy, the commit. If anything there fails, the commit included, the ref changes are put back (`_undone_if_failed`) and the step fails as a whole: no commit on the content branch without its versions and its audit record, no draft gone without its audit record. A failed undo is logged with the step and the branch only.
3. **Only then the one irreversible change**: removing the worktree (an open draft's saved files live only there), first its registration in the repository (`ContentGit.unregister_worktree`), then its folder. A folder that cannot be removed is logged and changes no state: without its registration a submitted draft reads as submitted, a discarded one has no branch, and the next open of the same name removes the folder first.

A ref that cannot be removed (second submit, discard) fails the step with 503 `repository_unavailable` before the database decides. Residual: a commit whose outcome the database never reports (the connection lost during `COMMIT`) is taken as failed. `tests/notebook_drafts/test_commit_fails.py` makes each step's commit fail and checks git, the worktree and the outbox.

## The worktree is the editor's

Everything in the drafts volume may have been made by the editor:

- **git never runs in a worktree.** git runs through `knots.repository.LocalGitRepository` (fixed argv, no shell, minimal environment, no system or global config, `core.fsmonitor=false`, `core.hooksPath=/dev/null`; here also `protocol.allow=never`), so no API module starts a process itself (ADR 0018 K4, the repository rule VL-5 in `packages/lint`). Every command is `git -C <content repository>`; the one command that writes into a new worktree names its git directory (inside the repository) and work tree explicitly. A commit's tree is built in the index of a scratch git directory in the API's temporary folder that shares the repository's objects (`commondir`), never in a worktree's index. A worktree's `.git` file pointing at a repository of the editor's is never read (tested with a config that would run a command). Worktrees are removed by deleting the folder and `git worktree prune`, never `git worktree remove` (which runs `git status` in the worktree).
- **Files are read with `os.fwalk` and `O_NOFOLLOW`** from the drafts folder down, component by component: regular files only, at most 2 MiB each, 8 MiB and 1000 files in all, content-path names only. Dot files and `__pycache__` are skipped. A link, a device or a FIFO is refused; a link in place of a folder (the person's, the worktree's, the capability's) is never followed. Blob ids are computed in Python, so listing a draft writes nothing into the repository; blobs are written with `--no-filters`.
- **Removing** never follows a link: a link in place of the person's folder or the worktree is removed itself.

## Where it may run

After the caller is authorized, `drafts_of` answers 503 when:

- `VIBESOAR_NOTEBOOK_DRAFTS_DIR` is not set (`drafts_unavailable`, the default);
- the content repository is the KNOTS source tree or contains it (`content_repository_refused`): the API never writes this repository's own `.git`;
- the drafts folder overlaps the repository (`drafts_folder_refused`).

Deployment: the API needs write access to the content repository and the drafts volume (the editor's `editor-drafts`, NB-073), both readable and writable by the editor's user for the worktrees. A submit moves the content branch with `update-ref`; a non-bare repository whose working copy has that branch checked out (the demo's `var/flows-repo`) then shows the change as not checked out until `git reset --hard`, as after any push.

## Modules

| Module | What |
| --- | --- |
| `routes.py` | the five routes, the rate limit |
| `editor_access.py` | `getEditorAccess` |
| `service.py` | open, list, submit (both calls), discard; the checks before a write |
| `git.py` | the git commands on the content repository |
| `workspace.py` | reading and removing a worktree without trusting it; blob ids, the content hash |
| `settings.py` | `VIBESOAR_NOTEBOOK_DRAFTS_*` |

Tests: `apps/api/tests/notebook_drafts/` (NB-015's world: a scratch database, a temporary content repository and drafts folder per test, the versions driven with `tests/notebooks/helpers.py`).

## Claude in the editor (NB-075, ADR 0022 E5)

`assistant.py` holds the `ai-assistant` switch and its audit, and the editor's side is in `infra/editor/claude/` and `infra/editor/egress/`.

| Setting | Default | |
| --- | --- | --- |
| `VIBESOAR_NOTEBOOK_DRAFTS_AI_ASSISTANT` | `off` | the switch; the editor's overlay `infra/editor/egress/compose.yml` turns it on |
| `VIBESOAR_NOTEBOOK_DRAFTS_AI_EGRESS` | `false` | the install has the egress entry for Anthropic's endpoints |
| `VIBESOAR_NOTEBOOK_DRAFTS_AI_ORGANISATION_RESTRICTED` | `false` | the editor's managed settings carry `forceLoginOrgUUID` |

- **`NotebookDraft.assistant`:**
  - switch off: `enabled: false`, `offReason: switched_off`;
  - switch on without the egress entry (air-gapped): `no_egress`;
  - both on: `enabled: true`;
  - `organisationRestricted` shows whether sign-in is limited to the bank's organisation, never the id.
- **The person.** A 200 of `GET /editor/access` names the person in `X-Knots-Editor-Person`, their user id and nothing else. nginx passes it to the editor's person router: one editor and one home per person, so each Claude sign-in stays with its person.
- **Session audit.** The editor's managed hooks leave `<drafts>/<user>/.assistant/<session>.start.json` and `.end.json`. They hold times, the source or end reason, and the counts of prompts and accepted edits. With the switch on, the guard does this on the person's next request, at most one look per person and process every 10 s:
  1. claims the files of the caller's own folder;
  2. checks each against a strict schema (`extra=forbid`): a file with any other field, or a free-text value, is refused whole and only counted in the log;
  3. writes one audit record each: `notebook.assistant_session_started` or `notebook.assistant_session_ended`, aggregate `notebook_editor`, actor the person, `reportedBy: editor`;
  4. deletes the files once committed.

  Folders are opened without following a link, and only the caller's own folder is read. These are the guard's only writes, and nothing when there is no file: an editor request without a report still writes no audit record.
- **Leavers.** `request_home_wipe(settings, user)` writes the tombstone `<drafts>/.leavers/<user>`, which holds only the time. The editor's router stops that person's editor and deletes their editor home, with the Claude sign-in. The call from the leaver flow is a contract change (NB-075 report).
- **`assistedBy`.** The notebook views read the `Assisted-by:` trailers of each version's commit (`vibesoar_api.notebooks.views.assisted_by`, NB-075's `[CONTRACT]` commit). A submitted draft reads them the same way (`service._assisted`).

No token, prompt, path or file name reaches the API: the schema has no field for them. `tests/notebook_drafts/test_assistant.py` looks for a marker prompt in the outbox, the log and the output.

# Agent brief (common to every issue)

Give an agent this brief, the issue's section of the backlog, and the path of its worktree (`.worktrees/<branch>`).

## Read first
1. `CLAUDE.md` in the worktree: project rules, NFRs, conventions.
2. The backlog: its decisions section and **your issue**. Skim the other issues of your wave so you know what your neighbours build. They run in parallel in their own worktrees, so do not build their parts.
3. The ADRs, contracts and policy your issue names. These are binding. Notes from earlier issues are in the run's progress file under "Notes".
4. The READMEs of every module you touch.

## Rules
- **Owns.** Edit only the paths your issue lists:
  - owning `apps/api/src/vibesoar_api/x/` includes `apps/api/tests/x/`;
  - a new workspace package includes its tests and its entry in the root `pyproject.toml` workspace members, plus `uv.lock`;
  - contracts (`packages/contracts*`), migrations and policy are frozen unless your issue owns them.

  If you need a change outside your Owns, never make it and never work around it, not even with a feature flag: `CLAUDE.md`'s Hard rule is the stricter one and wins. Write the exact diff to `var/orchestration/handoffs/<id>-contract-<n>.diff` (`git apply --check` clean on your HEAD), run `make check` with it applied and revert it, name it with its reason under "Contract change needed" in your final report, and stop there. Never edit someone else's files.
- **New routes.** Remove your route ids from `PENDING_ROUTES` in `apps/api/tests/test_contract_routes.py`. That one edit is allowed.
- **Bank context:**
  - deny by default;
  - every mutating endpoint writes one audit record and one activity entry;
  - no record values in logs, run reports or diffs: ids, counts and field names only;
  - secrets only through the secrets provider;
  - fictional data only: documentation IP ranges, `.example` domains, the demo people.
- **Types and strings.** mypy strict, no `Any`, no `type: ignore`. TS strict, no `any`, no `@ts-ignore`. New UI strings go in the catalog.
- **No comments.** Say it with names (a variable, an extracted function, a named constant). Only `# WORKAROUND(<issue id or upstream link>): <what and until when>` and `# EXTERNAL(<system>): <what the external dependency requires>` stay; `make lint` refuses any other (VL-1, `packages/lint/README.md`). Docstrings, and in TypeScript `/** */` doc blocks directly before a declaration, are allowed and are where the why goes (NFR and ADR references, security reasoning).
- **`make lint`'s message is the instruction.** Follow the fix it names; never suppress it. A suppression names exactly the rule it silences and why (`# noqa: S603 <reason>`, `// eslint-disable-next-line <rule> -- <reason>`), one that names no rule is refused, and a suppression is never added to make an existing finding pass. When a reviewer refuses the same pattern a second time, the fix is a rule (`packages/lint/README.md`, AN-077).
- **Dependencies.** Pin new ones exactly (`uv add --bounds exact`), and prefer what is already in `uv.lock`.
- **`make check`.** Before you finish, run it in the worktree after `export VIBESOAR_TEST_DATABASE_URL=$(grep '^VIBESOAR_DATABASE_URL=' <repo root>/.env | cut -d= -f2-)`. It must pass, and no existing test may be weakened. The database tests create and drop their own scratch databases on the dev stack's Postgres server (127.0.0.1:5432), so they leave the demo alone; never write the `vibesoar` database itself.
- **Docs only is not lint free.** ruff formats Python code blocks inside markdown (`docs/`, backlogs). Run `ruff format --check .` (or `make lint`) even when you changed only `.md` files.
- **Unique test package names.** Two test folders with the same name under different apps (for example `apps/api/tests/config` and `apps/worker/tests/config`) break pytest collection once both are on `main`, even when each branch passes alone. Check `ls apps/*/tests` before naming a new test folder.
- **The user's stack.** Never run `make demo-reset`, never start, stop or modify the containers or volumes of the user's stack (the compose project `knots` (before the move: `vibesoar`), `docs/runbook.md`), never run `scripts/knots_move/move.sh`, and never write to the user's `vibesoar` database. If you need a running stack, use an isolated compose project name and other ports, and tear it down afterwards.
- **Your own environment only.** `unset VIRTUAL_ENV` first: the shell may point at the main checkout's `.venv`, and one `uv run --active` re-points its editable packages at your worktree. Never use `--active`. Never use a plain `git stash`: the stash list is shared by every worktree, so `git stash pop` can take another session's entry. Use a WIP commit instead.
- **Isolated stack slot.** If the backlog assigns stack slots, use yours (project name, image tag, ports) and nothing else.
- **CPU and memory guardrails.** Several agents' checks on one machine can use up its memory together, and the kernel's OOM killer then ends any process, the editor and the shell included.
  - Run heavy commands through `scripts/orchestration/guard.sh <command>`: `make check`, full or large pytest runs, Vitest, `notebooks-test`, Docker builds, a slot's `up` or reset. It runs them at low priority, waits until there is room, and pauses or ends them before the PC runs out of memory.
  - Exit 137 from the guard means it ended your job for lack of memory: report it, don't retry in a loop.
  - Never search over `.worktrees/`, `node_modules/`, `.venv/` or `var/`. No `rg --no-ignore`, no `grep -r` from the repository root. Search inside your own worktree.
- **Commits.** Commit on your branch, never push, never merge.

## Final report (your last message)
- what you built, at a high level;
- the acceptance criteria as a checklist, each with evidence;
- the `make check` summary;
- "Contract change needed": each diff file in `var/orchestration/handoffs/` with its reason, or "none";
- notes for the issues that build on yours: how to call what you built.

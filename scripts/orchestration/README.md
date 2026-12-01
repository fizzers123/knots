# Orchestration: one agent per issue, merged one at a time

The vibe-coding kit: the tooling an orchestrator uses to run a wave backlog (`*_BACKLOG.md` at the root) with parallel agents. The whole loop, with a worked example, is in [docs/vibe-coding.md](../../docs/vibe-coding.md). The scripts carry no local assumption: the repository root comes from their own location, and the settings from the environment and the root `.env`.

| File | What it does |
|---|---|
| [AGENT_BRIEF.md](AGENT_BRIEF.md) | the brief every agent reads, whatever its issue |
| [briefs/](briefs/) | templates with `<repo>` placeholders: `rules.md` (standing rules), `wave-common.md` (a wave's common brief), `issue.md` (one issue, with or without a design stop). A run fills them in under the git-ignored `var/orchestration/briefs/` |
| `mergequeue.sh [--dry-run] [queue]` | merges the lines of `var/orchestration/merge-queue.txt` (`branch\|regex\|title`) one at a time; `--dry-run` judges each line and changes nothing |
| `mergeseq.sh <branch> <regex> <title> ...` | one merge after the other: `rebase_union.sh`, then `merge.sh` |
| `rebase_union.sh <branch>` | rebases onto `MERGE_BASE`; conflicts in the append-only files keep both sides (`union_conflicts.py`) |
| `merge.sh <branch> <regex> <title>` | the Owns check, `make check` through the guard, the merge and the check of main |
| `common.sh` | sourced by the four: `MERGE_BASE`, `PATH`, the append-only files, the timing-test lists, the Owns check, the database check |
| `guard.sh <command>` | runs a heavy job at low priority, one at a time, with a memory watchdog (Linux only) |
| `tests/` | the dry run and the database check in a scratch repository, the timing lists, the guide's worked example |

## Flow

1. One worktree and one branch per issue: `git worktree add .worktrees/<branch> -b <branch> main`, then copy `.env` in and run `make setup` there.
2. One agent per worktree, briefed with [AGENT_BRIEF.md](AGENT_BRIEF.md), the filled-in templates and the issue. Agents commit on their branch and never push or merge. Changes outside their Owns come back as `var/orchestration/handoffs/<id>-contract-<n>.diff`; the orchestrator applies approved ones as `[CONTRACT] (for <id>): ...` commits on the branch.
3. When an agent reports, queue its branch (`<branch>|<owns regex>|[XX-123] Title` in the queue file), check it with `mergequeue.sh --dry-run`, then run `mergequeue.sh`, or merge directly:

   ```sh
   scripts/orchestration/mergeseq.sh <branch> '<owns regex>' "[XX-123] Title" [<branch> <regex> <title> ...]
   ```

   For each branch, `mergeseq.sh` runs:
   - `rebase_union.sh`: rebases onto `MERGE_BASE`. Conflicts in the append-only shared files (`APPEND` in `common.sh`) keep both sides; any other conflict aborts.
   - `merge.sh`:
     1. refuses files outside the owns regex (the lockfiles are always allowed);
     2. runs `make check` in the worktree;
     3. merges `--no-ff`;
     4. checks `main` again only when its tree differs from the tested one, and reverts the merge if that check fails.

   Logs: `var/orchestration/` (`merge-<branch>.log`, `worktree-check-<branch>.log`, `main-check-<branch>.log`, `<branch>-merge.out`).

Environment:
- `.env` in the repository root with `VIBESOAR_DATABASE_URL`, which the DB tests use. A real merge without it stops before the rebase (`SETUP FAILED`); the dry run does not need it.
- `uv` and `pnpm` on `PATH` (`~/.local/bin` is added when it exists).
- `MERGE_BASE`: default `main`. The main checkout must have it checked out.
- `MERGE_TRAILER`: the merge commit's trailer, default `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Set it to your own agent's line.
- `GUARD_*`: the guard's thresholds (`guard.sh`, docs/vibe-coding.md).

## Lessons from the runs

- **Merge strictly one at a time, and nothing else heavy meanwhile.** Under load, Vitest times out and reports false failures, and the merge is reverted. A full `make check` took about 22 minutes on a laptop.
- **Don't edit a script while it runs.** Bash reads it as it goes.
- **Parallel agents share the test server** (GAPS run, 4 agents). Two `make check` runs at once can collide: the scratch-database sweep test sweeps the other run's databases. Time-based fixtures stamped at import time expire on a slow run; the firewall step-up fixture was one (fixed in the GAPS run). A merge refused for such a reason is retried, after checking the failing test alone.
- **One stack slot per agent.** Give each agent its own compose project, image tag and ports (`docs/history/gaps/GAPS_BACKLOG.md` section 0), and keep the default slot for the orchestrator.
- **On the WSL machine the project was built on**: `make check` takes about 14 minutes when quiet, about 20 to 25 with 4 agents. Playwright's Chromium needs `libnspr4`, `libnss3`, `libasound2t64` (`sudo apt-get install`); without sudo the agents extracted them with `apt-get download` + `dpkg -x` and set `LD_LIBRARY_PATH`.
- **Don't wait on a process with `pgrep -f <pattern>` or kill it with `pkill -f <pattern>`.** The waiting or killing command line matches its own pattern.
- **Agents must never touch the user's stack** (the compose project `knots` (before the move: `vibesoar`) with its containers and volumes, the `vibesoar` database). For e2e they start an isolated compose project on other ports and tear it down afterwards. The demo reset of the user's stack is the orchestrator's job.
- **Keycloak imports the realm only when its container is created.** After changes in `infra/keycloak/import/`, recreate the container (`up -d --force-recreate keycloak`), then `make dev-mfa-off` if codes were off.

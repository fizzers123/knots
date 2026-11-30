# Vibe coding KNOTS: backlogs, agents, contracts and the merge queue

KNOTS was built by coding agents, one agent per issue, with a human owner deciding the product questions and an orchestrator (a person or an agent) merging one branch at a time. This guide explains the whole loop so that anyone can keep building KNOTS that way. Every rule an agent needs is in [`CLAUDE.md`](../CLAUDE.md), which stays the agent's entry point. This file is for the person who runs the loop.

The worked example throughout is **AN-104**, "One canary watch never holds the worker's main loop for half a minute": a real issue of the analyst run, with a design stop and one contract diff, merged as `52827bf8` on its first queue attempt.

The commit ids in this guide are those of the history AN-104 was merged in. A repository started with a fresh history has the same files, without those commits.

## The kit

| Part | Where | Tracked |
|---|---|---|
| Rules for every agent: product, NFRs, architecture, definition of done | `CLAUDE.md` | yes |
| A wave's plan: the owner's decisions, the wave's rules, the issues | `<WAVE>_BACKLOG.md` at the root while the wave runs | yes |
| A wave's run state: one row per issue, then notes | `<WAVE>_PROGRESS.md` at the root while the wave runs | yes |
| A finished wave's backlog, progress and summary, moved with `git mv` and kept as they were | `docs/history/<wave>/`, listed in [docs/history/README.md](history/README.md) | yes |
| The brief every agent reads, whatever its issue | `scripts/orchestration/AGENT_BRIEF.md` | yes |
| Brief templates: standing rules, a wave's common brief, an issue brief | `scripts/orchestration/briefs/` (`rules.md`, `wave-common.md`, `issue.md`) | yes |
| A run's filled-in briefs | `var/orchestration/briefs/` (`rules.md`, `<wave>-common.md`, `<id>.md`) | no |
| Contract diffs from agents | `var/orchestration/handoffs/<id>-contract-<n>.diff` | no |
| The merge queue and its file | `scripts/orchestration/mergequeue.sh`, `var/orchestration/merge-queue.txt` | script yes, queue no |
| One merge: rebase, Owns check, `make check`, merge | `mergeseq.sh`, `rebase_union.sh`, `merge.sh`, `union_conflicts.py` | yes |
| Shared settings of those scripts | `scripts/orchestration/common.sh` | yes |
| The CPU and memory guard for heavy jobs | `scripts/orchestration/guard.sh` | yes |
| Logs of merges and checks | `var/orchestration/*.log`, `*-merge.out` | no |
| The lint rules that turn repeated review findings into checks | `packages/lint/`, `docs/lint-rules.md` | yes |

`var/` and `.worktrees/` are git-ignored. Everything a run writes stays there, so a run never dirties the tracked tree.

## What you need

- Linux. The guard reads `/proc/meminfo` and `/proc/loadavg` and needs `flock`, `setsid` and `ionice` (util-linux), `pgrep` (procps) and `nice`. **macOS and other systems are not supported:** there is no simple equivalent of the memory watchdog there, so the guard refuses to start (exit 2) rather than run a job unguarded. The queue's other scripts are plain bash and git, but `merge.sh` runs `make check` through the guard.
- git 2.38 or later (the dry run uses `git merge-tree --write-tree`), bash, `uv` and `pnpm` on `PATH` (installed as the [README](../README.md#prerequisites) says). The scripts add `~/.local/bin` to `PATH` when that folder exists, since uv's installer puts its binary there; pnpm's standalone installer adds its own folder to `PATH` in your shell profile.
- `.env` in the repository root (`make setup` copies `.env.example`), with **`VIBESOAR_DATABASE_URL`** pointing at the local Postgres server. `merge.sh` exports it as `VIBESOAR_TEST_DATABASE_URL`, so the merge check runs the database tests on scratch databases. A real merge without `.env` or with an empty value stops before any rebase: `SETUP FAILED: ... VIBESOAR_DATABASE_URL ...`. The database tests never skip quietly in a merge check.
- Each worktree gets `.env` and `secrets/dev-secrets.json` copied in, or `make dev-secrets` run in it. Without them the mock connectors answer as unavailable.

Nothing in the kit needs a remote, a site file or a host name. It works in any clone.

## 1. Write a wave backlog

A wave is a set of issues that agents can build in parallel. Its backlog, `<WAVE>_BACKLOG.md`, has three parts, in this order:

1. **The owner's decisions**, dated, often as a table of the owner's own words and what the backlog makes of them, and what is deliberately not in the wave. These bind every issue.
2. **The wave's rules**: what applies on top of `CLAUDE.md` (stack slots, migrations, timing, what never to touch).
3. **The issues.** Each one is a `####` heading with the id and a title phrased as the outcome, then:
   - **Added** (for an issue added during a run): the date and where it came from;
   - **Build**: what to build, with the constraints that matter, and "Design stop first" where the right design is not obvious yet;
   - **Owns**: the paths the agent may edit. Anything else is a contract change;
   - **Acceptance**: checks a reviewer can verify, always ending with `make check`.

Issues inside a wave must not depend on each other. If one needs another's result, it goes in a later wave or says "after AN-0xx".

AN-104 was added to `ANALYST_BACKLOG.md` during the run, from the report of an earlier issue, AN-101. Shortened:

> #### AN-104 One canary watch never holds the worker's main loop for half a minute
>
> - **Added 2026-11-27.** From AN-101's report. On the test host the first `canary.watch` after its `*/15` schedule took 26 s. [...]
> - **Build:** Measure first [...] The design report names the share of kernel starts. Then bound the watch [...]. A canary's verdict, its evidence and its audit record stay exactly as today; a canary never skips a check to be faster.
> - **Owns:** the worker's `canary` module and its tests; other files as contract diffs.
> - **Acceptance:** a test with the demo's PROD canary set [...] shows no single main-loop job longer than 5 s from canaries [...]; a canary's verdicts and audit records are byte-for-byte the same as before for the existing canary scenarios; `make check`.

## 2. Brief an agent

An agent gets three things: `CLAUDE.md` (it reads that by itself), the brief files, and its worktree. Branch `vs-<id>-<short-name>`, merge title `[<ID>] <title>`, merged by the local merge queue (section 5); the final report, not a pull request body, carries the acceptance checklist with its evidence.

1. Create the worktree from main, and give it the local files it needs:

   ```sh
   git worktree add .worktrees/vs-an104-canary-watch -b vs-an104-canary-watch main
   cp .env .worktrees/vs-an104-canary-watch/
   (cd .worktrees/vs-an104-canary-watch && make setup)
   ```

2. Once per run, fill in the standing rules from the tracked template `scripts/orchestration/briefs/rules.md`:

   ```sh
   mkdir -p var/orchestration/briefs
   sed "s#<repo>#$(git rev-parse --show-toplevel)#g; s#<backlog>#ANALYST_BACKLOG.md#g" \
     scripts/orchestration/briefs/rules.md > var/orchestration/briefs/rules.md
   ```

3. Once per wave, copy `scripts/orchestration/briefs/wave-common.md` to `var/orchestration/briefs/<wave>-common.md` and fill it in: the context, the design-report length, the trailer and the next free migration number.
4. Once per issue, copy `scripts/orchestration/briefs/issue.md` to `var/orchestration/briefs/<id>.md`. Keep one of its two variants, with or without a design stop, and add what is special about the issue: the context the agent cannot know, what to reuse, and what it must never do.
5. Start the agent with a one-line task: "Your brief is `var/orchestration/briefs/<id>.md`. Read it, the common brief and `rules.md` beside it, and follow them exactly."

The filled-in briefs stay untracked because they hold the machine's absolute paths. The templates hold `<repo>` instead.

AN-104's brief (`var/orchestration/briefs/an104.md`) pointed at its wave's common brief, named its branch, worktree and base commit, then added:

- **Design stop first:** measure, then send a design report (where a watch's time goes, the options, the worst case of each, your choice) and wait for my answer before you build.
- the context that another issue (AN-101) was still in the queue, and what not to change because of it;
- the safety rule in the issue's own terms: the canary is a bank's control evidence, so it never skips a check and its verdict, evidence and audit record stay the same. Faster comes from scheduling only;
- where to measure (a scratch database, never the owner's stack), no comments (VL-1), and `make check` through the guard.

## 3. The design stop

When the right design is not obvious, the brief says "Design stop first". The agent reads the code, measures if needed, and sends a short design report as its message, then stops. The report covers:

- what it found, by file and line;
- the options and the worst case of each;
- its choice;
- the files it will own;
- the contract diffs and any migration it expects.

The orchestrator answers by message: approved, approved with changes, or a different direction. The agent builds on that answer. The design report is the only planned stop. After it, the agent's final message is its report.

A design stop is cheap, and it catches the expensive mistakes before code exists: an Owns list that is too small, a contract change nobody planned, a choice that is the owner's to make. Use it whenever an issue says "measure first", touches security semantics, or could go two ways.

AN-104's design report went to the orchestrator as a message, and like every design report it is not kept in the repository. What it led to is recorded in the agent's commit `a4c09095`. The watch advances only the canaries whose checks read the database, and it defers one `vibesoar.canary.advance` job per running record canary: one queueing lock per run, at a priority below every other job. That job runs the unchanged `CanaryRunner.advance`, with the same steps, checks, verdicts, evidence and audit. The new job needed one file outside the issue's Owns, and that file became the contract diff.

## 4. Contract diffs, and who applies them

An agent edits only its Owns. When it needs a change anywhere else, such as a contract model, another module or the `Makefile`, it does not make it. Instead it:

1. writes the exact diff to `var/orchestration/handoffs/<id>-contract-<n>.diff`;
2. checks that the diff passes `git apply --check` on its HEAD;
3. runs `make check` with the diff applied, then reverts it;
4. lists each diff in its report, with its reason.

The **orchestrator** reviews each diff and applies the approved ones on the agent's branch as separate commits titled `[CONTRACT] (for <id>): <what>`. It then adds their paths to the branch's Owns regex in the queue line. The agent never commits outside its Owns. A diff another agent's work depends on is applied first, or both branches are queued in order.

AN-104 had one: `handoffs/an104-contract-1.diff` added `vibesoar.canary.advance` to the canary tasks in `apps/worker/src/vibesoar_worker/config/needs.py`. It is applied as `254d70b8 [CONTRACT] (for AN-104): the worker declares the canary advance task with the watch's needs`, on top of the agent's own commit `a4c09095`.

## 5. The merge queue and the guard

### The queue file

`var/orchestration/merge-queue.txt` holds one branch per line:

```
<branch>|<owns regex>|<merge title>
```

- **branch:** the branch in `.worktrees/<branch>`.
- **owns regex:** an extended regex, matched against each changed path. It is usually anchored and lists the exact files the branch changes, with the dots escaped. `uv.lock` and `pnpm-lock.yaml` always pass.
- **merge title:** `[<ID>] <title>`. The queue knows a branch merged when the subject of main's last commit contains `[<ID>]`.

AN-104's line, as it stood in the queue (the queue removes a line once it merges, so this one is rebuilt from the issue's Owns and its contract commit):

```
vs-an104-canary-watch|^(apps/worker/src/vibesoar_worker/canary/.*|apps/worker/tests/canary_runs/.*|apps/worker/src/vibesoar_worker/config/needs\.py)$|[AN-104] One canary watch never holds the worker's main loop for half a minute
```

### Running it

```sh
scripts/orchestration/mergequeue.sh --dry-run    # judge every line, change nothing
scripts/orchestration/mergequeue.sh > var/orchestration/mq-<run>.out 2>&1 &
```

The **dry run** reads each line the way `merge.sh` would. It checks:

- the title starts with `[<ID>]`;
- the branch and its worktree exist, and the worktree is on that branch and clean;
- the regex is valid;
- the branch changes no file outside its Owns;
- a merge with main has no conflict outside the append-only files.

It prints `<branch> would merge onto main as: <title>` or `<branch> would not merge: <reason>`, then a summary line, and exits 1 when any line would not merge. It never rebases, tests, merges or removes a line, and it needs no `.env`, no remote and no site file. It checks a merge of the two tips. The real run rebases commit by commit, which can still stop where a merge would not.

The **real run** takes the first line, merges it, removes it, and goes on, so you can append lines while it runs. For each line, `mergeseq.sh` runs:

1. `rebase_union.sh`: rebases onto main. A conflict in the append-only shared files (`APPEND` in `common.sh`) keeps both sides. Any other conflict aborts.
2. `merge.sh`:
   1. refuses a dirty worktree and any file outside the regex;
   2. runs `make -k check` in the worktree through the guard;
   3. merges `--no-ff` with the title and the trailer;
   4. checks main again only when its tree differs from the tested one, and reverts the merge if that check fails.

The queue's output lines are fixed, and monitors may grep them:

| Line | Meaning |
|---|---|
| `<branch> merged (<sha>) on attempt <n>` | merged |
| `<branch> not merged on attempt <n>; failures:` | then the failing test ids, up to 8 |
| `queue stopped at <branch>` | a failure that is not a timing test, no failing test at all (a setup or rebase failure), or a second timing failure |
| `queue empty` | nothing left |

A failure in the load-sensitive timing tests is handled twice:

- `merge.sh` reruns the `TIMING` tests alone under the benchmark lock;
- the queue retries a branch once after 10 minutes when every failure is in `QUEUE_RETRY`, which is `TIMING` plus the config loader's two-process switch test (added 2026-11-17 after it failed once under the load of three agents).

Both lists live in `common.sh`. `scripts/orchestration/tests/test_merge_queue.py` proves that they still match exactly the tests they matched before.

AN-104's queue output was `vs-an104-canary-watch merged (52827bf8) on attempt 1`. Its `var/orchestration/vs-an104-canary-watch-merge.out` read `rebased clean`, then `main: same tree as the tested branch, check skipped MERGED`: the branch was already on top of main, so the tested tree was main's tree.

### Settings

| Variable | Default | Meaning |
|---|---|---|
| `MERGE_BASE` | `main` | the branch every issue branch is rebased onto and merged into. The main checkout must have it checked out |
| `MERGE_TRAILER` | `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` | the trailer of each merge commit. Set it to your own agent's line, or your own |
| `VIBESOAR_DATABASE_URL` (in `.env`) | none: required for a real run | the database server the merge check's database tests use |
| `GUARD_START_MB`, `GUARD_START_LOAD` | 6000, 40 | the guard waits for this much free memory and at most this load before it starts a job |
| `GUARD_PAUSE_MB`, `GUARD_RESUME_MB`, `GUARD_KILL_MB`, `GUARD_MAX_PAUSE_S` | 3000, 5000, 1200, 900 | the guard pauses a job, resumes it, or ends it (exit 137) |

### The guard

`scripts/orchestration/guard.sh <command>` runs a heavy job (`make check`, large pytest or Vitest runs, Docker builds) so that it cannot take the machine down:

- it runs the job at low CPU and IO priority;
- it runs one guarded job at a time per repository (a lock in git's common directory, shared by every worktree). The lock is per repository, not per machine: a second clone on the same machine has its own lock, so run heavy jobs from one clone;
- it waits for room before it starts;
- it pauses the job's process group when memory runs low, and ends it with exit 137 before the kernel's OOM killer picks a victim.

Agents call it by its absolute path, so the main checkout's guard serves every worktree. Exit 137 means "ended for lack of memory": report it, don't loop. When rerunning a timing test alone, take the guard first and then the benchmark lock, the same order `make check` takes them. The reverse order deadlocks against a running check.

Don't edit a script while it runs, because bash reads it as it goes. A change to `mergequeue.sh` takes effect at the queue's next start. `mergeseq.sh` and `merge.sh` are read again for each branch.

## 6. The progress file

`<WAVE>_PROGRESS.md` is the run's state: one table row per issue, then dated notes. The orchestrator updates it after each report and each merge, and commits it on main between merges. The columns:

| Issue | Wave | Branch | Status | Merge commit | Notes |
|---|---|---|---|---|---|

Status moves from `not started` to `queued` to `merged`, with `reviewed, waits for <id>` where order matters. The notes column holds what the next person needs: the contract commits, the stricter choices, the follow-ups, and why a merge took more than one attempt. AN-104's row:

| Issue | Wave | Branch | Status | Merge commit | Notes |
|---|---|---|---|---|---|
| AN-104 One canary watch never holds the worker's main loop for half a minute (added 2026-11-27) | A9 | vs-an104-canary-watch | merged | 52827bf8 | from AN-101 |

A new wave adds its name to `ROOT_WAVES` in `packages/knots-sdk/tests/lint/test_history.py` when its files land at the root. When the wave ends, the orchestrator moves its files with `git mv` to `docs/history/<wave>/`, adds a line to `docs/history/README.md`, removes the name from `ROOT_WAVES`, and points every reference to them at the new path. The test refuses a reference left behind.

## 7. How the owner decides product questions

The owner decides what KNOTS should do. Agents and the orchestrator decide how.

- **Before a wave**, the owner's words go into the backlog's decisions section, quoted and dated, together with what is not in the wave and why.
- **During a run**, an agent that meets a product question does not guess. Where the issue leaves a detail open, it takes the stricter option, lists each such choice in its report, and names any question that only the owner can answer. The orchestrator collects these questions, asks the owner, and records the answers, dated, in the progress file's notes or a decisions file. An answer that changes an ADR goes into the ADR.
- **A finding becomes an issue.** When a report shows a gap, the orchestrator adds an issue to the running wave, marked "Added <date>. From <id>'s report." That is how AN-104 came from AN-101's report.
- **A repeated review finding becomes a rule.** When a reviewer refuses the same pattern a second time, the fix is a lint rule, not another note (`packages/lint/README.md`, AN-077).

## Lessons from the runs

Operational lessons, such as how long `make check` takes, merging strictly one at a time, and stack slots per agent, are kept in [`scripts/orchestration/README.md`](../scripts/orchestration/README.md).

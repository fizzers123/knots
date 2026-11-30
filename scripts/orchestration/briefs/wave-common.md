# Wave <wave>: the common brief (<first id> to <last id>)

Template (OS-004), one copy per wave. Fill in `<repo>` (the absolute path of the main checkout), `<backlog>`, `<wave>`, the ids and `<id>` (the issue id in lower case, as in `an104`). Delete the sections that do not apply.

Your issue is in `<backlog>`. Read the whole file first: the owner's decisions and the wave's rules come before the issues and bind every issue. Your own brief file (`<id>.md` beside this one) names your branch and anything special.

## Context

<What is merged already that this wave builds on, which summary or ADR to read first, which module READMEs and merge commits (`git log --format=%B <sha>`) explain it.>

## The design report

If your brief says "design stop", report your design first. Before you edit anything, make the design report your message and end your turn (I answer by message and you continue), under <300> words: what you found (file and line), the design, the files you will own, the contract diffs you expect, and any migration. Then build on my answer.

## Branch and Owns

- Your worktree is `<repo>/.worktrees/<branch>`, from main (the sha in your brief). Run `make setup` first; the worktree's `.env` and `secrets/dev-secrets.json` are already in place. Work only there.
- **Owns:** as your issue says. Anything else is a contract diff to `<repo>/var/orchestration/handoffs/<id>-contract-<n>.diff`. Each diff must pass `git apply --check` on your HEAD. Run `make check` with your diffs applied, then revert them. Report before writing more than small additions.
- **Migrations:** none unless the design needs one; report first (the next free number is <nnnn>; two issues that both need one: report, I renumber at merge).

## Rules

- `<repo>/var/orchestration/briefs/rules.md` applies (the tracked template is `scripts/orchestration/briefs/rules.md`), with `<backlog>`'s rules. Read `scripts/orchestration/AGENT_BRIEF.md` too, and the repository's `CLAUDE.md`.
- Call the guard by its absolute path: `<repo>/scripts/orchestration/guard.sh`. Run `make check` only through it.
- **Other agents run at once** on the other issues of this wave. Keep to your files.
- **Database tests:** scratch databases on the local Postgres server through the worktree's `.env`, dropped afterwards. Never the owner's demo database or any container of their stack.
- **No Docker stack, no e2e runs** unless your brief says otherwise. A spec you change is written, not run.
- If the permission check refuses an edit outside Owns, that file belongs in a diff; never work around it with a copy outside the repository.
- Never push, never add a remote, never publish anything. Never edit files outside the repository. Never print secrets. Never weaken a test, an acceptance criterion or a security rule. Where the issue leaves a detail open, choose the stricter option and list each such choice.
- Never use bare `git stash`, `git stash pop` or `git stash drop`: the stash list is shared by every worktree. Use a WIP commit instead.
- Commits end with `<trailer>`.
- **Main moves while you work:** other branches merge one at a time. I tell you when to rebase; rebase onto main before your final `make check`.
- **Before your final report,** wait for your own `make check` to finish. Your final message is the report, never "waiting" (the design report is the one planned stop).
- **Report** (your final message): the commit ids; the contract diffs, each with its reason; the acceptance checklist with evidence (test names); the `make check` result, naming every failure; what is unproven.

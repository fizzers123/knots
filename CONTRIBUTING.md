# Contributing to KNOTS

Thank you for helping. KNOTS is built the way this file describes, by people and by coding agents alike, and both follow the same rules. By taking part you agree to the [code of conduct](CODE_OF_CONDUCT.md). Security problems are never reported in public: see [SECURITY.md](SECURITY.md).

## Set up

You need Docker with Compose v2, `make`, [uv](https://docs.astral.sh/uv/) and pnpm 12.13.0 on `PATH` (the [README](README.md#prerequisites) lists the versions). uv brings Python 3.13 and pnpm brings Node 22 for this project only.

```sh
make setup   # creates .env from .env.example, installs both stacks from the lockfiles
make dev     # the local stack: PostgreSQL and Keycloak in Docker, mock world, API, worker and web on the host
make check   # typecheck, lint and test for both stacks: run it before every commit
```

`make check` needs PostgreSQL: keep `make dev` running, or run `make db-up` (PostgreSQL and Keycloak only) first. The database tests use `VIBESOAR_TEST_DATABASE_URL`, else `.env`'s `VIBESOAR_DATABASE_URL`, and skip without a reachable server; `VIBESOAR_REQUIRE_DB=1 make check` turns those skips into failures, as CI does.

`make help` lists every target. `make py-typecheck py-lint py-test` and `make ts-typecheck ts-lint ts-test` run one stack.

## How work is organised

- **Backlog.** Work is planned in waves. Each wave has a backlog file (`*_BACKLOG.md`) with the owner's decisions first, then the wave's rules, then its issues; a progress file (`*_PROGRESS.md`) records what was merged and the notes for later issues. [CLAUDE.md](CLAUDE.md) condenses the rules every issue follows: the product, the bank's requirements (NFR-01 to NFR-16), the architecture and the domain model.
- **Issue.** One issue at a time, in its own worktree. An issue names what to build, what it **owns** and its acceptance criteria. Branch `vs-<id>-<short-name>`, merge title `[<ID>] <title>`, merged by the local merge queue; the final report, not a pull request body, carries the acceptance checklist with its evidence. You are done when every criterion and the definition of done in `CLAUDE.md` are met.
- **Owns.** You edit only the paths your issue owns. A change anywhere else is a **contract change**: you do not make it and do not work around it. Write it as an exact diff to `var/orchestration/handoffs/<id>-contract-<n>.diff` (it must pass `git apply --check`), name it with its reason under "Contract change needed" in your report, and the maintainer who runs the wave decides and applies it. The contracts in `packages/contracts` (Pydantic, the source of the OpenAPI document and of the generated TypeScript client) change only this way, or through an issue that owns them.
- **Merge queue.** Branches are merged one at a time by the merge queue, `scripts/orchestration/mergequeue.sh`, which runs `mergeseq.sh` for each line of its queue file: rebase onto `main` (`rebase_union.sh`), then `merge.sh` refuses files outside the issue's Owns, runs `make check`, merges, and checks `main` again. Heavy commands run through `scripts/orchestration/guard.sh`, which waits for room and stops a job before the machine runs out of memory. [scripts/orchestration/README.md](scripts/orchestration/README.md) describes the queue.
- **The product owner** decides product questions. An issue that needs a decision stops with a short design report and continues on the answer.

The whole loop, with a worked example from a merged issue, is in the guide to building KNOTS with agents: [docs/vibe-coding.md](docs/vibe-coding.md).

## Rules for code

- **No comments.** Say it with names: a variable, an extracted function, a named constant. Only `# WORKAROUND(<issue id or upstream link>): <what and until when>` and `# EXTERNAL(<system>): <what the external dependency requires>` stay. Docstrings, and in TypeScript `/** */` blocks directly before a declaration, are where the why goes. `make lint` refuses any other comment (rule VL-1, [packages/lint/README.md](packages/lint/README.md)).
- **`make lint`'s message is the instruction.** Follow the fix it names. A suppression names exactly the rule it silences and why, and is never added to make an existing finding pass.
- **Types.** Python is mypy strict with no `Any` and no `# type: ignore`; TypeScript is strict with no `any` and no `@ts-ignore`.
- **Boundaries.** Every input that crosses a boundary (HTTP, queue, connector) is validated with Pydantic; the web app validates API responses with the generated zod schemas. Every mutating endpoint writes one audit record and one activity entry. New UI strings go through the i18n catalog.
- **Never weaken a test, an acceptance criterion or a security rule** to make something pass. If one cannot be met, say so.
- **Data.** No secrets, tokens, real names or real customer data in code, tests, fixtures or logs. Demo data is fictional: documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and `.example` domains.
- **Dependencies.** Pin exact versions (`uv add --bounds exact`; pnpm saves exact versions), keep the lockfiles committed, and prefer what is already locked. A new dependency must pass the licence check (`make test`, [docs/licences.md](docs/licences.md)): no GPL or AGPL in what ships.

## Submitting work from outside

1. Pick an issue of a running wave's backlog (`*_BACKLOG.md` at the root), or open a GitHub issue to propose one; the maintainer then adds it to a backlog with its Owns and acceptance criteria. One issue per branch.
2. Work on a branch named `vs-<id>-<short-name>` that changes only the issue's Owns, and meet the definition of done in `CLAUDE.md`, `make check` green included.
3. Open a GitHub pull request from that one branch. Its description carries what the final report carries: the acceptance checklist with its evidence, the `make check` result, and each contract diff with its reason (the diff in the description, not in the branch).
4. The maintainer reviews it and runs it through the merge queue, which rebases it onto `main`, checks it and merges it under the title `[<ID>] <title>`.

Security problems are never a public issue or pull request: report them as [SECURITY.md](SECURITY.md) says.

## Contributions written by agents

Contributions written with coding agents are welcome, under exactly the same rules: one issue, its Owns, contract changes as diffs, `make check` green, and a report with the acceptance checklist and its evidence. `CLAUDE.md` is the agent's entry point. Whoever submits the contribution is responsible for it, whether a person or an agent wrote the lines.

## Licence of contributions

KNOTS is licensed under the [GNU Affero General Public License v3.0 only](LICENSE) (AGPL-3.0-only). Unless you state otherwise, any contribution you submit is licensed under the same licence (AGPL-3.0-only), without additional terms or conditions.

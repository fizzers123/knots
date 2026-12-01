# Open-source backlog (wave OS)

KNOTS will be published as open source. The bank it was built for decided not to use it (2026-11-28). This wave prepares the repository so that it can be published without leaking anything private, and so that anyone can keep building it the way it was built: by agents working from a backlog, briefs, contracts and a merge queue.

## The owner's decisions (2026-11-28)

| Topic | Decision |
|---|---|
| Licence | Apache-2.0 |
| History | A fresh history: the public repository starts with one commit of the cleaned tree. The private repository keeps the full history. |
| Repositories | One public repository. Nothing is split off. |
| What stays private | Only an untracked site file with the owner's own values: IP addresses, host names, users, proxy, and any customisation. An example with placeholders is committed. |
| The vibe-coding kit | Public and working, as part of the product: `CLAUDE.md`, the backlogs, the brief templates, the merge queue, the guard and the orchestration scripts. Owner's words: "the merge scripts and the agent tooling and the idea that it can be continued to be vibe coded is an essential part of the products and need to go public". |
| Process documents of finished waves | Moved to `docs/history/`, scrubbed of private details. |
| Homelab deployment | Kept as a generic guide for self-hosting on two VMs, with documented placeholders. |
| Publishing | Not part of this wave. The public host is `github.com/fizzers123/knots`. The author of the initial commit and the security contact are the owner's to name before anything is pushed. |

## Rules for this wave

- Every rule in `CLAUDE.md` applies: Owns, contracts, no comments (VL-1), `make check`.
- **Nothing private is written into a tracked file, not even as a "do not use" example.** Private values are the owner's IP addresses, host names, domain, user names, real names, email addresses and proxy address. Placeholders use documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and `.example` names, as the demo data already does.
- The owner's deployment keeps working. Every script that needs a private value reads it from the site file. A change that would break the next deploy to knots-test is not done.
- Third-party texts (the licence text, a code of conduct) are copied verbatim from a copy found in the repository's own dependencies or from memory of the canonical text, and checked against the official wording. Never paraphrased.

## Issues

| Issue | Title | Runs |
|---|---|---|
| OS-001 | Apache-2.0, and the files an open-source project needs | now |
| OS-002 | One untracked site file holds every private value | now |
| OS-003 | A scan refuses private values in tracked files, and finds none | after OS-002 |
| OS-004 | The vibe-coding kit is complete, public and documented | now |
| OS-005 | Finished waves move to docs/history | last, while the merge queue is idle |
| OS-006 | A public export with a fresh history, never pushed | after OS-001 to OS-005 |
| OS-007 | A tracked deploy script for the two-host setup | after OS-002, with the owner's deploy sequence |
| OS-008 | A last independent check of the export for leaks and inconsistencies | after OS-006, before any push |

#### OS-001 Apache-2.0, and the files an open-source project needs

- **Build:**
  - `LICENSE` holds the verbatim Apache License 2.0 text. `NOTICE` names the project and its copyright line: "Copyright 2026 The KNOTS authors", since the owner's name stays private until they decide otherwise.
  - Every `pyproject.toml` declares `license = "Apache-2.0"`, and every `package.json` declares `"license": "Apache-2.0"`. A test checks that each workspace member declares it.
  - `CONTRIBUTING.md` covers how to set up (`make setup`, `make dev`, `make check`), how work is organised (backlog, issue, Owns, contracts, merge queue), the no-comments rule, and that agent-written contributions are welcome under the same rules. It links to OS-004's guide.
  - `SECURITY.md` says how to report a vulnerability. The contact is a placeholder, `security@knots.example`, which the owner replaces before publishing.
  - `CODE_OF_CONDUCT.md` is the Contributor Covenant 2.1, verbatim, with the same placeholder contact.
  - The licence check covers every runtime and bundled dependency (Python, npm, fonts, images, icons), and is compatible with Apache-2.0: no GPL or AGPL in what ships. Its report lists any dependency whose licence needs a `NOTICE` line, and those lines are added.
  - The root `README.md` gains a short licence section, and its opening reads for a stranger: what KNOTS is, that it is a demo built for a bank's security team, and how to run it.
- **Owns:** `LICENSE`, `NOTICE`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `README.md`, the `license` field of every `pyproject.toml` and `package.json` (an approved contract change; `uv.lock` and `pnpm-lock.yaml` change only if the lock records the field), the licence check's allowlist and its tests.
- **Acceptance:**
  - `LICENSE` matches the official text byte for byte, apart from line endings.
  - Every workspace member declares Apache-2.0.
  - The dependency report shows no copyleft licence in shipped code.
  - `make check` passes.

#### OS-002 One untracked site file holds every private value

- **Build:**
  - **Design stop first.** The report lists every tracked file that holds a private value: hosts, IPs, users, domain, proxy, the git remote of the knots-test bare repository, user names in paths. For each, it gives what the value is and where it will come from instead.
  - One site file, `infra/site/site.env`, is git-ignored. `infra/site/site.env.example` is committed with documented placeholders. Every homelab and deploy script, Makefile target and document reads its values from the site file, and says clearly which key is missing when one is.
  - Documents name roles, not hosts: "the test host" and "the production host". The environment names knots-test and knots-prod may stay only if they are generic names that the site file maps to real hosts.
  - The owner's own `site.env` is written from today's values in the main checkout only, never committed, with mode 600. The report says which keys it holds, never their values.
  - A test checks that every key a script reads is in the example.
- **Owns:** `infra/homelab/`, `scripts/homelab/`, `docs/homelab.md`, `docs/customer-demos.md`, the homelab targets of the `Makefile`, `infra/site/`, `.gitignore`, and the files the design report names (each listed there).
- **Acceptance:**
  - `git grep` finds none of the owner's values in tracked files. The check reads the values from the owner's site file, so the test never names them.
  - With the owner's site file in place, a dry run of the knots-test deploy builds the same commands as before.
  - `make check` passes.

#### OS-003 A scan refuses private values in tracked files, and finds none

- **Build:**
  - A repository lint rule, data-driven like the bank lint rules, refuses a tracked file that contains any value of the site file. It also refuses any value in an untracked deny list kept beside it: `infra/site/private-words.txt`, for names, emails and words the owner never wants published, such as a former employer's name.
  - The rule names the file and the line, and never prints the value.
  - It runs in `make lint` and in OS-006's export.
  - Without a site file the rule falls back to the deny list. Without either, it says so and passes, because a stranger's checkout has no private values.
  - Fix every finding outside OS-002's files. That includes the real names in the `GAPS_*` files, personal email addresses, and any `claude.ai` artifact or account link. The "VibeSOAR Pitch" artifact is described in words instead.
- **Owns:** the new rule in `packages/lint`, its tests and README section, and every file with a finding (listed in the report).
- **Acceptance:**
  - With the owner's site file and deny list in place, `make lint` has no findings.
  - A test plants a value in a scratch repository and the rule finds it without printing it.
  - `make check` passes.

#### OS-004 The vibe-coding kit is complete, public and documented

- **Build:**
  - **Design stop first.** The report covers what the kit is made of today: `CLAUDE.md`, `scripts/orchestration/`, the reusable briefs in the untracked `var/orchestration/briefs/` (`rules.md`, `a7-common.md`, `AGENT_BRIEF.md`), the backlog and progress formats, the merge queue's line format, the guard, the contract diff handoff. It says what a newcomer would miss.
  - The reusable brief templates become tracked files under `scripts/orchestration/briefs/`. Issue-specific briefs stay untracked.
  - The scripts carry no local assumption: no remote named after the owner's hosts, no absolute path, no user name. Defaults come from the repository or the site file.
  - `docs/vibe-coding.md` explains the whole loop for a newcomer, with a worked example taken from a real merged issue:
    - write a wave backlog;
    - brief an agent;
    - the design stop;
    - contract diffs and who applies them;
    - the merge queue and the guard;
    - the progress file;
    - how a human owner decides product questions.
  - `CLAUDE.md` is still the entry point for an agent, and links to the guide.
  - Not changed while the merge queue runs: the guard and the queue's behaviour. This issue documents them and makes them portable.
- **Owns:** `scripts/orchestration/` (the running queue is a separate process; a change to `mergequeue.sh` takes effect at the next start), `docs/vibe-coding.md`, `CLAUDE.md` (links and the kit section only).
- **Acceptance:**
  - A test runs the merge queue's dry run in a scratch repository with no site file and no remotes, and it works.
  - The guide's worked example matches the repository's real files.
  - `make check` passes.

#### OS-005 Finished waves move to docs/history

- **Build:** every finished wave's `*_BACKLOG.md`, `*_PROGRESS.md` and `*_SUMMARY.md` moves to `docs/history/<wave>/`. The waves that are running stay at the root (today `ANALYST_*` and `OPENSOURCE_*`). That includes `VIBESOAR_BACKLOG.md` and the plan files, whose paths `CLAUDE.md` and scripts refer to. Every link, script and test that names a moved path is updated. `docs/history/README.md` lists the waves in order, with one line each. Also the 3 tracked files that `.gitignore` ignores, found by OS-006 (`git ls-files -ci --exclude-standard`: `var/orchestration/handoffs/nb061-findings.md`, `nb061-shipped-readers.txt`, `nb071-from-nb060.md`): move each one to `docs/history/notebooks/` if it records something a reader needs, otherwise remove it from the index. Afterwards that command lists nothing.
- **Owns:** the moved files, `docs/history/`, and every file that names a moved path (listed in the report).
- **Acceptance:**
  - No link in the repository points to a moved path.
  - `make check` passes.
  - Runs while the merge queue is idle.

#### OS-006 A public export with a fresh history, never pushed

- **Build:**
  - `scripts/release/export-public.sh <dir> --author "<name> <email>"` writes a new repository in `<dir>`, outside the working tree, with one commit holding main's tracked tree.
  - It refuses to run when OS-003's scan finds anything, and when a git-ignored file would be included.
  - It runs `make setup` and `make check` in the export, and prints the commit id and a file count.
  - It never adds a remote and never pushes.
- **Owns:** `scripts/release/`, its tests, and its README section.
- **Acceptance:**
  - A test exports a scratch repository: one commit, no remote, ignored files left out.
  - A planted private value stops the export.
  - `make check` passes in a real export of main.

#### OS-007 A tracked deploy script for the two-host setup

- **Added 2026-11-28.** From OS-002's design report, option B, set aside there. Today the deploy sequence is kept in untracked scripts on the test host and in the orchestrator's notes: push to the bare repository; then over ssh, with umask 022 and PATH set: backup, pull, init, build, up, reset, smoke direct and through the proxy, snapshot. A public user has to rebuild it from `docs/homelab.md`.
- **Build:**
  - `scripts/homelab/deploy.sh test|prod` reads every value from the site file. It defaults to a dry run that prints the sequence.
  - `--run` executes it. For prod, it also needs `CONFIRM=yes`.
  - The orchestrator supplies the owner's current sequence, with the values replaced by keys, as the golden list.
- **Owns:** `scripts/homelab/deploy.sh`, its tests, the `homelab-deploy` Makefile target, `docs/homelab.md` (deploy section).
- **Acceptance:**
  - The dry run with the owner's site file prints the owner's current sequence.
  - The dry run with the example file prints only placeholders.
  - The first real run is on the test host only, and only with the owner's OK.
  - `make check` passes.

#### OS-008 A last independent check of the export for leaks and inconsistencies

- **Added 2026-11-28.** The owner asked for this before the first push: "check thoroughly once more that nothing is leaked or very inconsistent".
- **Who:** reviewers that built none of the OS issues and get only the export's path and this checklist, not the builders' reports. Each finding names the file and line and the role of the value ("a LAN address"), never the value. The orchestrator verifies each finding before it counts.
- **What runs on the export (OS-006's one-commit tree), not on the working repository:**
  - **Leaks: values.**
    - OS-003's scan, with the owner's site file and private word list.
    - A secret scanner over every file. This is a pinned tool run from a scratch directory, never added as a dependency. It looks for high-entropy strings, keys, tokens, TOTP seeds and passwords, and lists every hit as demo or real.
    - Every email address, IP address, URL and host name in the tree, each judged as documentation range, `.example`, a public project URL or a finding.
  - **Leaks: places that hide data.**
    - Jupyter notebook outputs and metadata.
    - Image and PDF metadata (EXIF, author, paths).
    - Fixtures, recorded replays and snapshots.
    - Lockfile registry URLs.
    - Generated files, and binary files.
    - Git metadata in the export: the author, the committer, no remote, no reflog.
  - **Leaks: people and places.** Real names, the owner's employer or bank, the homelab and its hosts, `claude.ai` links, chat or session ids, and local paths.
  - **Consistency.**
    - A clean clone of the export with no `.env` and no site file: `make setup`, `make dev-secrets`, `make check` and `make dev` work as the README says.
    - Every link in Markdown resolves.
    - The README, `CONTRIBUTING.md`, `CLAUDE.md` and `docs/vibe-coding.md` agree on the commands and the workflow.
    - KNOTS and VibeSOAR are named as the README explains.
    - Every package declares Apache-2.0, and `NOTICE` lists what it must.
    - `docs/history/` reads as history, and no live document points to a moved path.
- **Outcome:** a short report with three lists: findings fixed (each through an issue and the merge queue, followed by a fresh export and a recheck), findings accepted (each with the reason, for the owner), and what was checked and found clean.
- **Acceptance:**
  - No open leak finding.
  - The owner has read the accepted list.
  - The owner gives the final go. Only then is anything pushed to `github.com/fizzers123/knots`.

#### OS-009 The review's leak findings are fixed

- **Added 2026-11-29.** From OS-008's reviewers R1 and R2, checked by the orchestrator against the owner's site file (no value printed).
- **Build:**
  - `scripts/homelab/tests/test_public_proxy.py` (lines about 160-197 and 263): the upstream-proxy test addresses are derived from the owner's real proxy address (the same /16 and last octet). Replace every private address in this file with a value that has no relation to it: a documentation address where any address works, or a round generic private one (such as `10.0.0.10`) where the test needs a private address. Do the same for the one private address each in `apps/api/tests/auth/test_demo_password_only.py:120` and `infra/editor/egress/tests/test_proxy.py:74`.
  - `docs/history/gaps/GAPS_PROGRESS.md:69`: a misspelled variant of a private host name sits beside a placeholder. Replace the whole host name with the matching `<KNOTS_SITE_*>` placeholder.
  - `docs/history/gaps/` (`GAPS_SUMMARY.md` 3, 10-14, 43; `GAPS_PROGRESS.md` 5, 11-16, 46, 47, 57, 67; `GAPS_BACKLOG.md` 103): the owner's homelab is described in detail. Keep what happened and why, but drop the hosts' make-up and security posture: the hypervisor product and CPU type, CPU models, RAM and VM sizes, OS, kernel and Docker versions, passwordless sudo, the ssh config setup, the country the setup is reachable from, when it is exposed, and the mapping of public names to LAN names. Say "the test host", "the reverse proxy", "the hypervisor".
  - `packages/demo-stories/tests/demo_stories/test_catalog.py:188`: the refused host looks like a real, registrable `.ch` domain. Use a clearly fictional name that still exercises the same refusal.
- **Owns:** the files named above.
- **Acceptance:** VL-11 passes with the owner's files (the orchestrator runs it). Each test still tests the same rule (the same refusal or acceptance) with the new value. No other text in `docs/history/` changes. `make check`.

#### OS-010 The review's consistency findings are fixed

- **Added 2026-11-29.** From OS-008's reviewer R3 (consistency of the export f06928ed), checked by the orchestrator. A newcomer who reads the root docs must find one current, true way to build, check and contribute.
- **Build:**
  - **`make check` needs PostgreSQL.** `README.md` quick start, `CONTRIBUTING.md` and `CLAUDE.md` Commands say to run `make db-up` (or `make dev`) before `make check`, that the database tests skip without a server, and that `VIBESOAR_REQUIRE_DB=1` turns those skips into failures (as CI does). `scripts/release/README.md` names a target that works without `make docker-build` first.
  - **`CLAUDE.md` describes how work runs now**, not Wave 0:
    - line 3: KNOTS, not "VibeSOAR demo". The binding plan is the running wave's backlog at the root (`*_BACKLOG.md`); `docs/history/vibesoar/VIBESOAR_BACKLOG.md` is the original plan, kept for the domain's background. Where they disagree, the running wave's backlog wins.
    - Hard rule: the contracts (`packages/contracts`, `packages/contracts-ts`) change only through an issue that owns them or a contract diff; drop "only VS-002 owns" and the VS-022 exception. A change outside Owns goes to `var/orchestration/handoffs/<id>-contract-<n>.diff` with its reason, named under "Contract change needed" in the final report, and the agent stops there: one procedure, the same as the Vibe-coding kit section and `docs/vibe-coding.md`.
    - Working rules: waves run one after another, issues inside a wave run in parallel; no "Wave 0 runs first"; "Use the contracts in `packages/contracts`. Do not change them" says "except through a contract diff".
    - Branch `vs-<id>-<short-name>`, merge title `[<ID>] <title>`, merged by the local merge queue; the final report (not a PR body) carries the acceptance checklist. The same wording in `CONTRIBUTING.md`, `scripts/orchestration/briefs/rules.md` and `docs/vibe-coding.md`.
    - Every visible product name in it says KNOTS ("Track is always KNOTS"). Internal identifiers (`vibesoar_*`, `vs-*`, `VIBESOAR_*`) stay. Add `CLAUDE.md` and `CONTRIBUTING.md` to the docs `apps/web/src/shell/brand.test.ts` checks.
  - **`scripts/orchestration/AGENT_BRIEF.md`:** a missing contract change is never worked around, not even with a feature flag (the stricter rule of `CLAUDE.md` wins). The dated anecdotes (the owner's permission date, the out-of-memory incident) become plain reasons with no date or story.
  - **pnpm without Node.** `README.md` installs pnpm 12.13.0 in a way that needs no Node already installed (pnpm's standalone installer, pinned to that version), so "You do not need to install Python or Node yourself" is true. `docs/runbook.md` (about 123 and 139-140) describes the same install.
  - **The mock world.** `README.md`'s list of what `make dev` starts and its service and port table, and `docs/runbook.md`'s port list (about 43), include the mock world on 127.0.0.1:8010.
  - **CI.** `README.md` (about 153) says the pipeline is defined in `.gitlab-ci.yml` for GitLab and that the GitHub repository has no workflow yet. Do not add one.
  - **`CONTRIBUTING.md`:** the merge queue's entry point is `mergequeue.sh` (as `CLAUDE.md` and `docs/vibe-coding.md` say). Add how an outside contributor submits work: a GitHub pull request from one branch per issue that meets the definition of done; the maintainer runs it through the merge queue. Security reports go through `SECURITY.md`, never a public issue.
  - **Nits:**
    - `README.md` (about 146): "never expose it to the internet" is consistent with `docs/homelab.md` section 11 (for example: not without the reverse proxy, TLS and the hardening of that section).
    - The guard's lock is per repository (git's common directory). Say so in the `scripts/orchestration/guard.sh` header, `scripts/release/README.md` (about 19) and `docs/vibe-coding.md` (about 203).
    - `docs/runbook.md` (about 51): no "0009 at the time of writing"; name the command that shows the latest migration.
    - `README.md` (about 30): no pointer to KN-090. Say plainly what is not done yet, or drop it.
    - `README.md` (about 32): drop "Recreate the Keycloak container after pulling this change".
    - `README.md` (about 151): describe uv's `exclude-newer` as a fixed cutoff date that is moved forward on purpose, and pnpm's `minimumReleaseAge` as a rolling 14 days.
- **Owns:** `CLAUDE.md`, `README.md`, `CONTRIBUTING.md`, `docs/vibe-coding.md`, `docs/runbook.md`, `scripts/orchestration/AGENT_BRIEF.md`, `scripts/orchestration/briefs/rules.md`, `scripts/orchestration/guard.sh` (header only), `scripts/release/README.md`, `apps/web/src/shell/brand.test.ts`.
- **Not in scope:** `docs/history/`, the ADRs, `OPENSOURCE_*` and `ANALYST_*` (the orchestrator updates the wave files at publication), any code change.
- **Acceptance:** each item above holds, with the file and line in the report. Every command a changed doc tells a newcomer to run exists (`make help`, the scripts). The brand test checks the two new docs and passes. Links still resolve. `make check`.

#### OS-011 The owner's answers on the review

- **Added 2026-11-29.** The owner's answers to OS-008's accept candidates: remove the demo date; remove the mention of OpenCTI on the test host; no GitHub workflow for now; a private contact for conduct reports (`knots.keg576@passmail.net`). The CTI example port matched the owner's real one, so it changes too. Done by the orchestrator.
- **Build:** the CTI example in `docs/homelab.md`, `infra/homelab/.env.homelab.example` and the tests uses port 9443; `docs/history/notebooks/NOTEBOOKS_PROGRESS.md` no longer dates the demo; `docs/threat-model.md` names no OpenCTI on the test host; `CODE_OF_CONDUCT.md` names the private contact. The `ANALYST_*` files are the orchestrator's and change on main.
- **Owns:** the files named above.
- **Acceptance:** VL-11 with the owner's files; the tests that read the changed files pass; `make check`.

#### OS-012 Public updates fast-forward on top of the published history

- **Added 2026-11-30.** KNOTS was published on 2026-11-30 as one fresh commit (`461cb7ff` on `github.com/fizzers123/knots` `main`). The private repository keeps its own history, so every later export is a new root commit, and pushing it would need a force push that rewrites the public history. Contributors who cloned it would break. Public updates must be ordinary commits on top of what is published.
- **Build:** design report first.
  - `scripts/release/export-public.sh --onto <commit>`: the new export's commit gets the published commit as its parent, with the same tree rules, scan, setup and check as today. Its message says what changed in words (from the private commit titles since the last export, scrubbed by the same scan), never a private commit id.
  - Where the export reads the published commit from: a local clone or fetch of the public repository into the export folder, never a remote added to the private repository.
  - A local, untracked record of which private `main` commit each public commit was exported from, so the next export knows where to start.
  - Refuses when the published commit is not an ancestor of what it would push, so a push never needs force.
  - Tests beside the existing export tests (a scratch "published" repository, two exports in a row, a refused case).
- **Owns:** `scripts/release/` and its tests.
- **Acceptance:** two exports in a row give a two-commit history whose second commit has the first as parent; `git push` without force succeeds against a scratch bare repository; the scan still runs on the new tree; `make check`.

#### OS-013 A short demo video in the README

- **Added 2026-11-30.** The owner asked for "a short video demo of knots in the readme". A visitor on GitHub should see in under two minutes what KNOTS is: the unified alert view, its entities, activity feed and actions.
- **Build:** design report first: the storyboard, the tools, the sizes, and how the README shows it.
  - **Story:** 60 to 120 seconds of the demo scenario from `docs/demo-script.md`: `SEC-INC-48213` (the alert with its entities and activity feed, a containment action with its dry-run and four-eyes approval), then firewall rule `#88` and the request ticket that created it (provenance), and one compliance clock. Fictional seed data only.
  - **Recording:** a reproducible script (a Playwright spec or operator with video recording) against an isolated stack on slot 2, after a fresh demo reset. A make target runs it end to end. Never the owner's stack.
  - **README:** GitHub shows an image inline but not a video file from the repository. So the README shows an animated preview (GIF or animated WebP) that links to the full video file in the repository. The README says how to regenerate both.
  - **Size and licence:** the preview at most 8 MB and the video at most 20 MB. No new tool with a GPL licence, every new dependency pinned and allowed by the licence check, no CDN or runtime download (NFR-01, NFR-10).
- **Also in the README (the owner, 2026-11-30):** no semicolons in its prose (rewrite each as two sentences, a comma or a list; code blocks and inline code keep theirs where the syntax needs them), and no mention of a bank as the design customer (README line 7): describe who KNOTS is for without it.
- **Owns:** `docs/media/` (new), the recording script and its test, `README.md`; a make target as a contract diff.
- **Acceptance:** the make target produces both files from a fresh reset; the README shows the preview and links the video; the files are within their sizes; VL-11 passes on them (no private value in frames or metadata, checked by the orchestrator); `make check`.

#### OS-014 The containers are named knots

- **Added 2026-11-30.** The owner: "it's okay if we use vibesoar inside some code, but the containers should be named knots". The local compose project is `name: vibesoar` (`infra/docker-compose.yml`), so a newcomer sees `vibesoar-api-1`, `vibesoar-postgres-1`, the network `vibesoar_default` and the volume `vibesoar_pgdata`, and the images are tagged `vibesoar-backend:dev`. The homelab already uses `knots-homelab`; the isolated e2e stack already uses `knots-e2e`.
- **Build:** design report first.
  - The compose project is `knots`, so containers, network and volumes say knots. The locally built images are tagged `knots-backend:dev` (and `knots-web` where one exists) everywhere they are named: compose files, the Makefile, the homelab scripts, CI and the docs.
  - Internal names stay: Python packages `vibesoar_*`, `VIBESOAR_*` settings, database and role names (`vibesoar`, `vibesoar_worker`), the Keycloak client id.
  - **An existing install keeps its data.** On a machine that already has the `vibesoar` project (the owner's PC), a plain rename would start on empty volumes. Provide a one-time, documented move (a script the owner runs, never run by an agent or a test against a real stack) that stops the old project, copies each `vibesoar_*` volume into its `knots_*` counterpart, and leaves the old volumes in place until the owner removes them. `make dev` and `make docker-up` say so when they find the old project's containers or volumes.
  - The homelab: check that its project and image names need no move; if images are renamed there, the next deploy builds them under the new name.
  - Tests and docs that name containers or images (for example `vibesoar-worker-1`, `vibesoar-backend:dev`) follow.
- **Owns:** `infra/docker-compose.yml`, `infra/docker/`, `e2e/stack/`, the docs that name containers or images, the move script and its test; the `Makefile`, the homelab scripts and `.gitlab-ci.yml` as contract diffs.
- **Owns extended 2026-11-30 (design review):** `scripts/dev_mfa.sh`, `infra/editor/`, `scripts/kernel_bench/`, `scripts/check_licenses.py` and `scripts/licenses/tests/`, the tests `test_compose_reset.py`, `test_openbao_stack.py` and `test_homelab.py`, `e2e/tests/08-layers.spec.ts` and `11-sign-out.spec.ts`, and `scripts/orchestration/AGENT_BRIEF.md` and `README.md`. The `Makefile`, `pyproject.toml`, `.gitlab-ci.yml` and `scripts/homelab/lib.sh` stay contract diffs. The guards refuse both `knots` and the legacy `vibesoar` through one named constant; the move check runs from `db-up`, `docker-up` and `dev`, never from `make check`.
- **Acceptance:** `docker compose config` shows project `knots` and only `knots-*` image tags for built images; no tracked file outside `docs/history/` names a `vibesoar-*` container, network, volume or image, except the move script's source names; the move script's test runs on scratch volumes of a scratch project; the runbook and README describe the move. `make check`.

#### OS-015 The demo video's pointer is never behind the caption, with a voiceover

- **Added 2026-11-30.** The owner, watching OS-013's video: in the alert scene the drawn pointer clicks the Context tabs (Endpoint, Network) behind the caption bar, so the viewer cannot see what is clicked. `glideAndClick` (`e2e/operators/video/overlay.ts`) uses `scrollIntoViewIfNeeded`, which counts an element under the caption bar as visible.
- **Build:** before the pointer glides to a target, scroll so the target's box ends above the caption band with a margin (the band's height is the overlay's own, one constant). The take fails, rather than records, when a pointer target or a highlighted element would still intersect the band (a check in the operator, plus a unit test of the geometry). Check every scene's stills for the same problem, then record a new take on an isolated slot and rebuild both files (`make demo-video CONFIRM=yes`). The size limits stay.
- **Voiceover (the owner, 2026-11-30: "also add a voiceover"):** the video gets a spoken narration. It is generated offline on the developer's machine by a local text-to-speech engine, never a cloud service, so `make demo-video` stays reproducible without an account or a key. The engine and the voice are pinned, and their licences allow redistributing the generated audio in an Apache-2.0 repository (for example a public-domain voice); the design report names them with their licence texts. The narration script lives in the storyboard beside the captions (the captions stay, for viewers without sound). Each scene lasts as long as its spoken line, and the audio track is muxed into the WebM (Opus). The GIF stays silent.
- **Design stop:** the engine, the voice and their licences, how the narration is installed (a pinned download into a git-ignored cache, never at runtime of the product), and the narration script per scene.
- **Owns:** `e2e/operators/video/`, `scripts/demo_video/`, `docs/media/knots-demo.webm`, `docs/media/knots-demo.gif`, the README's "Demo video" section; the `Makefile` and lockfiles as contract diffs.
- **Acceptance:** no scene shows the pointer or its target behind the caption (one still per click, not only per scene, sent with the report); the geometry test; the WebM carries the narration, in sync with the captions (a test checks every scene is at least as long as its line); the sizes within their limits; VL-11 clean; `make check`. The next public update does not wait for it (the owner, 2026-11-30: the GitHub update is more important); a synthetic voice is fine.

#### OS-016 A second demo video: the admin interface

- **Added 2026-11-30.** The owner: "can you also add the admin interface to it, maybe a separate video". A second video, `docs/media/knots-admin.webm`, with OS-015's narration and pointer rules, shows what a platform admin (`admin1`, `platform_admin`) does in KNOTS: for example the capabilities and their step providers, connectors and their health, a flow or notebook version promoted to PROD by a second admin (`admin2`, four eyes), roles and the work-role activation, the audit trail and its verification. The admin sees no business data by default (NFR-04), and the video says so.
- **Build:** after OS-015, on the same tooling (a second storyboard and operator, one `make` target per video or a `VIDEO=` choice). **Design stop:** the storyboard (scenes, captions, narration, 90 to 150 seconds) from what the admin interface really offers today.
- **Owns:** `e2e/operators/video/`, `scripts/demo_video/`, `docs/media/knots-admin.*`, the README's "Demo video" section; the `Makefile` as a contract diff.
- **Acceptance:** the video from a fresh reset on an isolated slot, one still per click with the report, VL-11 clean, the README links it (a small preview GIF only if both previews stay within 12 MB together), `make check`.

#### OS-017 The public update finds the private commit the published one came from by its tree

- **Added 2026-12-01.** The first real update with OS-012's `export-public.sh --onto 461cb7ff` refused: "no commit of main has its tree (name it with --since)". Yet `1c213baa`, on main's first-parent line, has exactly the published tree. The tree search at `export-public.sh` (the `git log --first-parent --format='%H %T' | awk '… { print $1; exit }'` pipe) stops `awk` at the first match, `git log` dies of SIGPIPE, and under `pipefail` the substitution fails, so a match is only found when it is the last commit `git log` writes. The update went out with `--since 1c213baa`.
- **Fix:** a search that cannot fail on its own early exit (for example `awk` that reads to the end, or `git rev-list` with the tree compared in the shell), and a test whose matching commit has many first-parent commits after it (enough to fill the pipe), which fails today.
- **Owns:** `scripts/release/`.
- **Acceptance:** the new test fails before and passes after; the record-first, tree-second, `--since`-third order is unchanged; `make check`.

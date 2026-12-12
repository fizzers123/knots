# KNOTS

**One platform. Every security process. Connected.**

KNOTS ("Knits all Operations Together in Security") is a new kind of SOAR platform. Low-code automation is painful to operate and does not scale, so KNOTS takes a different approach: integrations and automations are developed with AI, in Python, and rigorous tests and checks make sure that fast development does not cost reliability.

KNOTS is self-hosted and built for an entire CISO organization: the SOC, firewall policy, identity and compliance. This repository is a demo of it, not a supported product. Incidents, firewall and access requests, tasks and reviews are work items with an activity feed. Orchestration, firewall policy with provenance, just-in-time privileged access and regulatory reporting clocks sit on top. The products an organization already runs (EDR, firewalls, Active Directory, Entra ID, PAM, scanners) are integrated through connectors. The demo ships simulated ones and fictional seed data, so it runs without any of them, makes no calls to SaaS services or CDNs, and works offline after the first install.

[![KNOTS in under two minutes: the unified alert SEC-INC-48213 with its entities and activity feed, a mail purge with its dry run and four-eyes approval, the provenance of firewall rule #88 and the reporting clocks](docs/media/knots-demo.gif)](docs/media/knots-demo.webm)

The preview above runs at double speed. Select it for the full video ([WebM with a spoken narration, 1 min 24 s](docs/media/knots-demo.webm)), or read how it is made in [Demo video](#demo-video). All data in it is fictional.

To run it on a Linux machine with Docker, uv, pnpm and make (see [Prerequisites](#prerequisites) and [Quick start](#quick-start)):

```sh
git clone https://github.com/fizzers123/knots.git && cd knots
make setup   # installs the Python and Node dependencies from the lockfiles
make dev     # starts the stack, with the web app on http://127.0.0.1:5173
```

How KNOTS is built and how to keep building it: [docs/vibe-coding.md](docs/vibe-coding.md). [CONTRIBUTING.md](CONTRIBUTING.md) explains how to join in. KNOTS is licensed under the [GNU AGPL v3.0](#licence).

- Plan and issues: [docs/history/knots/KNOTS_BACKLOG.md](docs/history/knots/KNOTS_BACKLOG.md), and the first demo's [docs/history/vibesoar/VIBESOAR_BACKLOG.md](docs/history/vibesoar/VIBESOAR_BACKLOG.md). Every finished wave is in [docs/history](docs/history/README.md), and the running waves keep their backlogs at the root
- Terms used in the UI and the docs: [docs/glossary.md](docs/glossary.md)
- Rules for coding agents: [CLAUDE.md](CLAUDE.md)
- Stack decision: [docs/adr/0001-stack.md](docs/adr/0001-stack.md)
- Operations (install, offline bundle, database roles, backup): [docs/runbook.md](docs/runbook.md)
- Demo walk-through: [docs/demo-script.md](docs/demo-script.md)
- Logo, colours and usage: [apps/web/public/brand/README.md](apps/web/public/brand/README.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md)
- Reporting a vulnerability: [SECURITY.md](SECURITY.md)
- [Code of conduct](CODE_OF_CONDUCT.md)

### Product name and internal identifiers

Everything a person sees says KNOTS: the web app, the login page and the docs. Internal identifiers keep the demo's original code name `vibesoar`, so no existing setup breaks ([ADR 0010](docs/adr/0010-knots-rebrand-of-the-product-surface.md), decision D2): the Python packages (`vibesoar_api`, `vibesoar_db`, …), the npm scopes (`@vibesoar/web`), the environment variables (`VIBESOAR_*`), the database `vibesoar`, the Keycloak realm `vibesoar` (visible in login URLs as `/realms/vibesoar/`), task, metric and actor names, and the CLIs (`vs-db`, `vs-audit`, …). They have not been renamed yet.

The Keycloak login page uses the bundled `knots` login theme (`infra/keycloak/themes/knots/`, extends Keycloak's `keycloak.v2`, no external fonts or assets). Compose mounts it read-only into the Keycloak container, and the realm selects it with `"loginTheme": "knots"`.

## Demo video

[docs/media/knots-demo.webm](docs/media/knots-demo.webm) (1280 x 720, VP9, with a spoken narration in Opus) and its animated preview [docs/media/knots-demo.gif](docs/media/knots-demo.gif) (960 x 540, double speed, silent) show the demo scenario of [docs/demo-script.md](docs/demo-script.md) on fictional seed data:

1. R. Keller's queue, and the unified alert `SEC-INC-48213` with the entities its integrated products answered (device, user, C2 address, rule, mail, sandbox).
2. The activity feed, with a system note for every action.
3. Containment: a high-risk mail purge, its dry run of both mailboxes, then the approval request.
4. Four eyes: M. Steiner approves in the Approvals inbox, and the worker runs the purge.
5. Rule `#88` and its provenance: the request `FW-REQ-31402` that created it, with its owners and approvals.
6. The reporting clocks of FINMA, BACS and DORA.

Both files are made by `make demo-video CONFIRM=yes`, end to end, on an isolated stack (`e2e/stack/README.md`), never on the developer's. It resets the demo (`make demo-reset`, about 25 minutes), then:

1. `scripts/demo_video/voice.py fetch` downloads the narration's voice and pronouncing dictionary once into the git-ignored `var/cache/demo-voice/`, from pinned URLs, and checks each file's size and SHA-256. It is the only download, and nothing in `make check`, CI or the product runs it.
2. `scripts/demo_video/narrate.py` speaks each scene's line offline into `var/demo-video/narration/`, one WAV per scene, and notes each line's length.
3. The Playwright operator `e2e/operators/video/demo-video.op.ts` records the take (the page alone, at 1280 x 720, signed in before the recording starts). Each scene lasts at least as long as its line. After the take it lays every line at the moment its caption appeared and encodes the track as Opus with Chromium's own WebCodecs encoder.
4. `scripts/demo_video/knots_video.py` builds both files. It trims and encodes the video again with the ffmpeg build Playwright installs with Chromium, copies the narration in, and writes the preview with Pillow. Playwright's video runs on its own clock, so the step finds the captions in the take's frames and starts each line with its caption as the viewer sees it.

The take, the narration, the frames, one still per scene and one still per click (`var/demo-video/clicks/`) stay in the git-ignored `var/demo-video/`. Build the isolated stack's images first, as `e2e/stack/README.md` shows. Then, with the variables of the isolated stack set:

```sh
export COMPOSE_PROJECT_NAME=knots-e2e DEMO_COMPOSE_OVERLAY=e2e/stack/docker-compose.isolated.yml \
  DEMO_ENV_FILE=var/isolated.env DEMO_API_URL=http://127.0.0.1:18000 \
  DEMO_MOCK_WORLD_URL=http://127.0.0.1:18010 \
  E2E_WEB_URL=http://127.0.0.1:14173 E2E_API_URL=http://127.0.0.1:18000 \
  VIBESOAR_DATABASE_URL=$(grep '^VIBESOAR_DATABASE_URL=' var/isolated.env | cut -d= -f2-)
make demo-video CONFIRM=yes   # reset, narrate, record, build
make demo-video-record        # narrate, record and build only, on a world freshly reset by make demo-reset
```

The build fails, and never trims silently, when the video is over 20 MB or the preview over 7.5 MB (a margin under its limit of 8 MB). It also fails when a scene ended before its line, or when the video has no Opus track. The preview uses 6 frames per video second, or 5 or 4 when a higher rate would not fit. It removes the video encoder's noise and draws only the pixels that change, so a still screen costs next to nothing.

The storyboard (each scene's caption and spoken line, and a lexicon for the words the dictionary lacks) is `e2e/operators/video/storyboard.json`, read by `storyboard.ts` and `narrate.py`. Its unit tests keep the take between 60 and 120 seconds, and every caption and line free of host names and private addresses. A line holds words only, with numbers spelled out. The captions stay for viewers without sound.

The drawn pointer is never behind the caption bar. The bar is a fixed band (`CAPTION_BAND_PX` in `e2e/operators/video/geometry.ts`). Before the pointer glides to a target, the operator scrolls the target above the band with a margin. The take fails, rather than records, when a target or a highlighted element would still reach into the band, or is covered where the pointer would rest.

### The narration's voice

| Part | What | Licence | Source (pinned in `scripts/demo_video/voice.py`) |
|---|---|---|---|
| Voice | "LJSpeech (high)" for Piper, by Bryce Beattie, trained from scratch (no base checkpoint) | Public domain ("Feel free to use these for any legal and ethical purpose") | Hugging Face `rhasspy/piper-voices`, commit `a2a2ad27`, `en/en_US/ljspeech/high/` with its `MODEL_CARD`, and the author's page brycebeattie.com/files/tts |
| Dataset | The LJ Speech Dataset 1.1: LibriVox recordings of texts in the public domain | Public domain | keithito.com/LJ-Speech-Dataset |
| Pronunciations | CMUdict, turned into the voice's phonemes by `scripts/demo_video/phonemes.py` | BSD-2-Clause, Copyright (C) 1993-2015 Carnegie Mellon University | github.com/cmusphinx/cmudict, commit `74790861` |
| Engine | ONNX Runtime 1.31.0, a dev dependency in `uv.lock` | MIT | PyPI |

No cloud service, account or key is involved, and no GPL tool: neither the piper program nor espeak-ng (GPL-3.0) runs. The voice was trained on espeak-ng's British English phonemes. `phonemes.py` spells each word from CMUdict in that phoneme set. It emits only the symbols whose embeddings the voice trained. A word that is neither in CMUdict nor in the storyboard's lexicon stops the narration. Its tests use a few verbatim CMUdict lines in `scripts/demo_video/tests/fixtures/`, with CMUdict's licence beside them, so they run offline.

## Prerequisites

| Tool | Version | Install |
|---|---|---|
| uv | 0.13 or newer | `curl -LsSf https://astral.sh/uv/install.sh \| sh` |
| pnpm | 12.13.0 | `curl -fsSL https://get.pnpm.io/install.sh \| env PNPM_VERSION=12.13.0 sh -` |
| Docker with Compose v2 | any recent | your distribution |
| make | any | your distribution |

You do not need to install Python or Node yourself. uv installs Python 3.13 into the project `.venv`. pnpm's standalone installer puts a single pnpm binary that brings its own runtime on your `PATH` (through your shell profile: open a new shell afterwards), so it needs no Node, and pnpm then downloads Node 22.23.3 for this project only (`devEngines.runtime` in `package.json`).

## Quick start

```sh
make setup   # creates .env from .env.example, installs Python and Node dependencies
make dev     # postgres and keycloak in Docker, migrations, login roles, then mock world, api,
             # worker, activity consumer, identity reconciler, audit writer and web on the host
make check   # typecheck, lint and test, needs PostgreSQL (make dev or make db-up running)
```

`make check` needs PostgreSQL on `127.0.0.1:5432` for its database tests: keep `make dev` running, or start only PostgreSQL and Keycloak with `make db-up` (`make db-down` stops them). Each database test creates and drops its own scratch database on the server of `VIBESOAR_TEST_DATABASE_URL`, else of `.env`'s `VIBESOAR_DATABASE_URL`. Without a reachable server those tests skip. `VIBESOAR_REQUIRE_DB=1 make check` turns the skips into failures, as CI does.

| Service | URL |
|---|---|
| API | http://127.0.0.1:8000 (`/healthz`, `/readyz`, `/openapi.json`, but no Swagger UI, which would load from a CDN) |
| Worker health | http://127.0.0.1:8001/healthz |
| Web | http://127.0.0.1:5173 |
| Keycloak | http://127.0.0.1:8080 (admin password in `.env`) |
| Mock world (the simulated products) | http://127.0.0.1:8010 (`/healthz` and `/readyz`, every other route needs a token) |
| PostgreSQL | 127.0.0.1:5432 |

All ports are bound to `127.0.0.1`. The worker reports `503` on `/readyz` until the database schema exists (VS-003).

To run everything in containers instead:

```sh
make docker-build
make docker-up      # web on http://127.0.0.1:4173
make docker-down
```

The compose project is called `knots`. Its containers, network and volumes are named after it (`knots-api-1`, `knots_pgdata`), and the images built here are `knots-backend:dev` and `knots-web:dev`. An install from before this name keeps its data in the old project `vibesoar`. While that project runs, or while it has volumes and `knots` has none, `make dev` and `make docker-up` stop and say so. Run `scripts/knots_move/move.sh` once to copy its volumes into the new project (`docs/runbook.md`, "Moving an install to the knots project"). The old volumes stay until you remove them.

## First sign-in

1. Load the demo data. There are two ways:
   - The seeded history only, with `make dev` running: `uv run vs-db seed demo` in a second terminal. The web app is on http://127.0.0.1:5173. `make dev` gives an empty stack for development: every connector is `connector_unavailable` until the demo reset's `capabilities` step activates the connector definitions.
   - The full live demo, on the container stack: `make docker-build`, `make docker-up`, then `make demo-reset CONFIRM=yes`. The reset takes about 15 to 25 minutes, and it deletes and rebuilds the local demo database. The web app is on http://127.0.0.1:4173. `make demo-reset` works on the container stack by default (`STACK=compose` in `scripts/demo_reset.sh`), so do not run it beside `make dev`.
2. Open the web app. It sends you to the Keycloak sign-in page. Sign in as `rkeller` (password `local-dev-only-rkeller`).
3. A one-time code is required. `make demo-login ONLY=rkeller` prints his password, his roles and his current code (`WATCH=1` refreshes it, and without `ONLY` it lists every demo user). Type the password and the code into the sign-in page. The published demo seeds behind the codes are in [infra/keycloak/README.md](infra/keycloak/README.md#totp-required-for-everybody). On your own machine, `make dev-mfa-off` turns the code off entirely (then restart the API with `make dev` or `make docker-up`), and `make dev-mfa-on` turns it on again.
4. The other demo people and their roles are in the [users table](infra/keycloak/README.md#users), for example the approver `msteiner`, the auditor `auditor1` and the platform admin `admin1`. They start with no role, and the top bar's **Activate a role to work** switches theirs on with a fresh one-time code.

## Everyday commands

Run `make help` for the full list.

| Command | What it does |
|---|---|
| `make check` | typecheck, lint and test for both stacks (the definition of done) |
| `make typecheck` | mypy strict for every Python member, tsc for TypeScript |
| `make lint` | ruff, ESLint, Prettier, and a ban on type-ignore comments |
| `make test` | pytest and Vitest |
| `make format` | apply ruff and Prettier formatting |
| `make demo-reset` | local only: delete the demo database and seed it fresh (asks for the database name, `CONFIRM=yes` skips the question) |
| `make demo-play` | the demo people work every story of the reset's plan to its stage, again (only the missing steps) |
| `make demo-showcase` | the showcase of [docs/demo-script.md](docs/demo-script.md) add-on D: a notebook change in PROD, tested end to end |
| `make demo-login` | every demo user with password, roles and current one-time code (`ONLY=<user>` filters, `WATCH=1` refreshes) |
| `make audit` | pip-audit and pnpm audit (needs network) |
| `make sbom` | CycloneDX SBOMs into `reports/` |
| `make licenses` | check all dependencies against `licenses-allowlist.toml` |

### Tests in parallel

`make py-test` (and so `make test` and `make check`) runs pytest in two steps:

1. Every test except the `benchmark` and `serial` ones, spread over `PYTEST_WORKERS`
   pytest-xdist worker processes (default 8). `--dist load` hands the tests out in about
   their collection order, as a serial run takes them: some suites freeze a time at import
   (for example a step-up that is valid for 5 minutes) and must run soon after it.
2. The tests marked `serial` alone, in one process, under the machine-wide lock of
   `make py-bench` (two runs never take this step at once). They hold a wall-clock
   budget (a timeout, a TTL, a latency) that must not share the machine with the workers:
   single tests with `@pytest.mark.serial`, and all of `apps/worker/tests/enrichment`
   (its conftest marks them, because the enrichment runs on a 5-second budget).

The default of 8 workers leaves room for other agents and the merge queue on the same
machine and the same Postgres server (`max_connections` 100). `make py-test
PYTEST_WORKERS=16` uses more, `PYTEST_WORKERS=0` runs step 1 in a single process. Plain
`uv run pytest` stays serial and runs the `serial` tests along with the rest.

Every test database has a random suffix (`vibesoar_test_<area>_<hex>`), so the workers of
one run, and two runs in two worktrees, never share one. A new database fixture keeps
that pattern. A new test with a wall-clock assertion gets `@pytest.mark.serial`. The
`benchmark` tests stay in `make py-bench`, one at a time on the machine.

## Repository layout

```
apps/api            FastAPI app (Python)
apps/worker         Procrastinate workers (Python)
apps/web            React app (TypeScript)
packages/*          shared Python packages, and packages/contracts-ts is generated TypeScript
infra/              docker-compose, Dockerfiles, Keycloak realm import and login theme, OpenBao (opt-in)
docs/               ADRs, runbook, threat model, demo script
e2e/                Playwright tests
```

New feature modules are subpackages, for example `apps/api/src/vibesoar_api/tickets/`. The API mounts the `router` each one exports, and the worker imports each one so their tasks register. You never edit `main.py` to add a module.

## Offline and air-gapped use (NFR-01)

After one online `make setup`, both caches are populated:

```sh
make setup-offline   # reinstall from the uv cache and pnpm store, no network
make wheelhouse      # download every Python wheel to vendor/wheels for transfer
```

Nothing in the apps calls an external host at runtime.

## Homelab

The demo on one Linux host with Docker, reached from the home network over HTTPS (LV-050). Caddy is the only published service (ports 80 and 443) and serves `https://knots.home.arpa` (web app and API) and `https://auth.knots.home.arpa` (Keycloak). TLS comes from Caddy's offline CA or your own certificate. Configuration and every generated secret live in `infra/homelab/.env.homelab` (0600, from `.env.homelab.example`). The overlay is `infra/homelab/docker-compose.homelab.yml`, and the scripts are in `scripts/homelab/`.

```sh
make homelab-init homelab-build homelab-up     # secrets, images, start behind Caddy
make homelab-reset CONFIRM=yes                 # the live demo with the Playwright operators
make homelab-status homelab-smoke              # requirements (Landlock), ports, TLS, sign-in end to end
```

Backup and restore (`homelab-backup`, `homelab-restore BACKUP=...`), image export for a host without internet, trusting the CA, codes off for a demo, troubleshooting: [docs/homelab.md](docs/homelab.md). Demo only: never expose it to the internet directly. Show it outside your home network only behind your own reverse proxy, with TLS, an access list and the settings of [section 11](docs/homelab.md#11-behind-your-own-reverse-proxy), and only while you present it.

## Supply chain (NFR-10)

- `uv.lock` and `pnpm-lock.yaml` are committed, and every direct dependency is pinned to an exact version.
- No release younger than 14 days gets into a lockfile. uv's `exclude-newer` in `pyproject.toml` is a fixed cutoff date: uv resolves nothing published after it, and it is moved forward on purpose, to a date at least 14 days back, when the dependencies are updated. pnpm's `minimumReleaseAge` in `pnpm-workspace.yaml` is a rolling 14 days (20160 minutes).
- A security fix can be let through earlier. Each such exception goes into `[tool.uv.exclude-newer-package]` with the advisory it closes.
- CI is defined in [.gitlab-ci.yml](.gitlab-ci.yml), for GitLab. The GitHub repository has no workflow yet. The pipeline re-checks the pnpm lockfile against these rules. It also runs both audits, publishes both SBOMs and checks licenses.
- psycopg is LGPL-3.0. It is allowed as a named exception because it is used unmodified as a library.
- What ships (the backend, notebook and editor images, the web bundle, fonts and images) is checked by `make test`: every licence is on the allowlist or a named exception, no GPL or AGPL code is linked or bundled, and each dependency whose licence asks for a notice has its line in [NOTICE](NOTICE). The report is [docs/licences.md](docs/licences.md), and `uv run python scripts/check_licenses.py --report` regenerates it.

## Licence

KNOTS is licensed under the [GNU Affero General Public License v3.0 only](LICENSE) (AGPL-3.0-only). Copyright 2026 The KNOTS authors. See [NOTICE](NOTICE) for the attribution notices of the third-party software that its images and web bundle include, and [docs/licences.md](docs/licences.md) for the licence of every shipped dependency. Contributions are accepted under the same licence ([CONTRIBUTING.md](CONTRIBUTING.md)).

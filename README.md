# KNOTS

**One platform. Every security process. Connected.**

KNOTS ("Knits all Operations Together in Security") is a new kind of SOAR platform. Low-code automation is painful to operate and does not scale, so KNOTS takes a different approach: integrations and automations are developed with AI, in Python, and rigorous tests and checks make sure that fast development does not cost reliability.

KNOTS is self-hosted and built for an entire CISO organization (the SOC, firewall policy, identity and compliance), with a large bank as its design customer; this repository is a demo of it, not a supported product. Incidents, firewall and access requests, tasks and reviews are work items with an activity feed; orchestration, firewall policy with provenance, just-in-time privileged access and regulatory reporting clocks sit on top. The products a bank already runs (EDR, firewalls, Active Directory, Entra ID, PAM, scanners) are integrated through connectors. The demo ships simulated ones and fictional seed data, so it runs without any of them, makes no calls to SaaS services or CDNs, and works offline after the first install.

To run it on a Linux machine with Docker, uv, pnpm and make (see [Prerequisites](#prerequisites) and [Quick start](#quick-start)):

```sh
git clone https://github.com/fizzers123/knots.git && cd knots
make setup   # installs the Python and Node dependencies from the lockfiles
make dev     # starts the stack; the web app is on http://127.0.0.1:5173
```

How KNOTS is built and how to keep building it: [docs/vibe-coding.md](docs/vibe-coding.md). [CONTRIBUTING.md](CONTRIBUTING.md) explains how to join in. KNOTS is licensed under the [Apache License 2.0](#licence).

- Plan and issues: [docs/history/knots/KNOTS_BACKLOG.md](docs/history/knots/KNOTS_BACKLOG.md), and the first demo's [docs/history/vibesoar/VIBESOAR_BACKLOG.md](docs/history/vibesoar/VIBESOAR_BACKLOG.md). Every finished wave is in [docs/history](docs/history/README.md); the running waves keep their backlogs at the root
- Terms used in the UI and the docs: [docs/glossary.md](docs/glossary.md)
- Rules for coding agents: [CLAUDE.md](CLAUDE.md)
- Stack decision: [docs/adr/0001-stack.md](docs/adr/0001-stack.md)
- Operations (install, offline bundle, database roles, backup): [docs/runbook.md](docs/runbook.md)
- Demo walk-through: [docs/demo-script.md](docs/demo-script.md)
- Logo, colours and usage: [apps/web/public/brand/README.md](apps/web/public/brand/README.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md); reporting a vulnerability: [SECURITY.md](SECURITY.md); [code of conduct](CODE_OF_CONDUCT.md)

### Product name and internal identifiers

Everything a person sees says KNOTS: the web app, the login page and the docs. Internal identifiers keep the demo's original code name `vibesoar`, so no existing setup breaks ([ADR 0010](docs/adr/0010-knots-rebrand-of-the-product-surface.md), decision D2): the Python packages (`vibesoar_api`, `vibesoar_db`, …), the npm scopes (`@vibesoar/web`), the environment variables (`VIBESOAR_*`), the database `vibesoar`, the Keycloak realm `vibesoar` (visible in login URLs as `/realms/vibesoar/`), task, metric and actor names, and the CLIs (`vs-db`, `vs-audit`, …). They have not been renamed yet.

The Keycloak login page uses the bundled `knots` login theme (`infra/keycloak/themes/knots/`, extends Keycloak's `keycloak.v2`, no external fonts or assets). Compose mounts it read-only into the Keycloak container; the realm selects it with `"loginTheme": "knots"`.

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
make dev     # postgres and keycloak in Docker; migrations, login roles, then mock world, api,
             # worker, activity consumer, identity reconciler, audit writer and web on the host
make check   # typecheck, lint and test; needs PostgreSQL (make dev or make db-up running)
```

`make check` needs PostgreSQL on `127.0.0.1:5432` for its database tests: keep `make dev` running, or start only PostgreSQL and Keycloak with `make db-up` (`make db-down` stops them). Each database test creates and drops its own scratch database on the server of `VIBESOAR_TEST_DATABASE_URL`, else of `.env`'s `VIBESOAR_DATABASE_URL`. Without a reachable server those tests skip; `VIBESOAR_REQUIRE_DB=1 make check` turns the skips into failures, as CI does.

| Service | URL |
|---|---|
| API | http://127.0.0.1:8000 (`/healthz`, `/readyz`, `/openapi.json`; no Swagger UI, it would load from a CDN) |
| Worker health | http://127.0.0.1:8001/healthz |
| Web | http://127.0.0.1:5173 |
| Keycloak | http://127.0.0.1:8080 (admin password in `.env`) |
| Mock world (the simulated products) | http://127.0.0.1:8010 (`/healthz`, `/readyz`; every other route needs a token) |
| PostgreSQL | 127.0.0.1:5432 |

All ports are bound to `127.0.0.1`. The worker reports `503` on `/readyz` until the database schema exists (VS-003).

To run everything in containers instead:

```sh
make docker-build
make docker-up      # web on http://127.0.0.1:4173
make docker-down
```

## Everyday commands

Run `make help` for the full list.

| Command | What it does |
|---|---|
| `make check` | typecheck, lint and test for both stacks (the definition of done) |
| `make typecheck` | mypy strict for every Python member, tsc for TypeScript |
| `make lint` | ruff, ESLint, Prettier, and a ban on type-ignore comments |
| `make test` | pytest and Vitest |
| `make format` | apply ruff and Prettier formatting |
| `make demo-reset` | local only: delete the demo database and seed it fresh (asks for the database name; `CONFIRM=yes` skips the question) |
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
   (its conftest marks them; the enrichment runs on a 5-second budget).

The default of 8 workers leaves room for other agents and the merge queue on the same
machine and the same Postgres server (`max_connections` 100). `make py-test
PYTEST_WORKERS=16` uses more, `PYTEST_WORKERS=0` runs step 1 in a single process. Plain
`uv run pytest` stays serial and runs the `serial` tests along with the rest.

Every test database has a random suffix (`vibesoar_test_<area>_<hex>`), so the workers of
one run, and two runs in two worktrees, never share one. A new database fixture keeps
that pattern; a new test with a wall-clock assertion gets `@pytest.mark.serial`. The
`benchmark` tests stay in `make py-bench`, one at a time on the machine.

## Repository layout

```
apps/api            FastAPI app (Python)
apps/worker         Procrastinate workers (Python)
apps/web            React app (TypeScript)
packages/*          shared Python packages; packages/contracts-ts is generated TypeScript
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

The demo on one Linux host with Docker, reached from the home network over HTTPS (LV-050). Caddy is the only published service (ports 80 and 443) and serves `https://knots.home.arpa` (web app and API) and `https://auth.knots.home.arpa` (Keycloak); TLS comes from Caddy's offline CA or your own certificate. Configuration and every generated secret live in `infra/homelab/.env.homelab` (0600, from `.env.homelab.example`); the overlay is `infra/homelab/docker-compose.homelab.yml`, the scripts are in `scripts/homelab/`.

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
- CI is defined in [.gitlab-ci.yml](.gitlab-ci.yml), for GitLab; the GitHub repository has no workflow yet. The pipeline re-checks the pnpm lockfile against these rules. It also runs both audits, publishes both SBOMs and checks licenses.
- psycopg is LGPL-3.0. It is allowed as a named exception because it is used unmodified as a library.
- What ships (the backend, notebook and editor images, the web bundle, fonts and images) is checked by `make test`: every licence is on the allowlist or a named exception, no GPL or AGPL code is linked or bundled, and each dependency whose licence asks for a notice has its line in [NOTICE](NOTICE). The report is [docs/licences.md](docs/licences.md); `uv run python scripts/check_licenses.py --report` regenerates it.

## Licence

KNOTS is licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 The KNOTS authors; see [NOTICE](NOTICE) for the attribution notices of the third-party software that its images and web bundle include, and [docs/licences.md](docs/licences.md) for the licence of every shipped dependency. Contributions are accepted under the same licence ([CONTRIBUTING.md](CONTRIBUTING.md)).

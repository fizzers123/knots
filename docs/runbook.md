# KNOTS runbook

Operating guide for the KNOTS demo: installation (also air-gapped), configuration, database roles, backup and restore, key rotation, break-glass, audit export to a SIEM and the manual security and accessibility checks.

**Read this first.**

- This is a **demo**. Everything in `.env.example`, `infra/keycloak/import/` and the seed data is fictional and for a developer laptop only. The passwords and TOTP seeds in the repository protect nothing.
- Status: all issues of Waves 0 to 4 are on `main` (see `docs/history/vibesoar/SUMMARY.md`). Where something is still missing for production, this guide says so with **Pending:**. Do not work around those gaps in production.
- Unless a step says otherwise, every command runs from the repository root.

Contents:

1. [Requirements](#1-requirements)
2. [Install with network access](#2-install-with-network-access)
3. [Install offline or air-gapped](#3-install-offline-or-air-gapped)
4. [Run the stack](#4-run-the-stack)
5. [Configuration](#5-configuration)
6. [Database roles and row level security](#6-database-roles-and-row-level-security)
7. [Backup and restore](#7-backup-and-restore)
8. [Key rotation](#8-key-rotation)
9. [Break-glass without KNOTS](#9-break-glass-without-knots)
10. [Audit trail: verify and export to the SIEM](#10-audit-trail-verify-and-export-to-the-siem)
11. [Manual checks: Lighthouse and OWASP ZAP](#11-manual-checks-lighthouse-and-owasp-zap)
12. [Flows: authoring and the demo repository](#12-flows-authoring-and-the-demo-repository)
13. [Troubleshooting](#13-troubleshooting)
14. [Configuration: versioned access rules](#14-configuration-versioned-access-rules)
15. [Connectors as content](#15-connectors-as-content)
16. [Layers](#16-layers)
17. [Screenshots and files in comments](#17-screenshots-and-files-in-comments)
18. [Capabilities and notebooks](#18-capabilities-and-notebooks)

## 1. Requirements

| Tool | Version | Notes |
|---|---|---|
| Linux x86_64 | any recent | The wheelhouse and the Docker images are built for this platform |
| uv | 0.13 or newer | Installs Python 3.13 into `.venv` |
| pnpm | 12.13.0 | pnpm's standalone installer, pinned: `curl -fsSL https://get.pnpm.io/install.sh \| env PNPM_VERSION=12.13.0 sh -` (a single binary with its own runtime, so no Node is needed first). It downloads Node 22.23.3 for this project only (`devEngines.runtime` in `package.json`) |
| Docker with Compose v2 | any recent | PostgreSQL 16.14 and Keycloak 26.8.0 |
| make | any | Single entry point (`make help`) |
| psql, pg_dump | 16 | Optional on the host: every database command below also works through `docker compose exec postgres` |

Ports, all bound to `127.0.0.1`: API 8000, worker health 8001, mock world (the simulated products) 8010, web dev server 5173, web preview or web container 4173, Keycloak 8080, PostgreSQL 5432.

## 2. Install with network access

```sh
export PATH="$HOME/.local/bin:$PATH"   # uv; pnpm's installer adds its own folder in your shell profile
make setup                               # creates .env from .env.example, uv sync --locked, pnpm install --frozen-lockfile
make db-up                               # postgres and keycloak (imports the realm on first start)
uv run vs-db migrate                     # schema up to the latest revision
uv run vs-db seed demo                   # demo data; idempotent
make check                               # typecheck, lint and test for both stacks
```

`uv run vs-db current` prints the revision the database is at; `ls packages/db/src/vibesoar_db/migrations/versions | tail -1` shows the latest migration, which `migrate` reaches. `make check` needs PostgreSQL on 127.0.0.1 for the database tests; each test creates and drops its own database `vibesoar_test_<random>`.

`seed demo` writes the migrated history of Example Privatbank AG (every work item below SEC-INC-48213, tagged `migrated-history`) and is idempotent; the live work items come from the demo reset below. `uv run vs-db seed smoke` writes one ticket for a quick check.

### 2.1 Demo reset: the live demo (LV-020)

`make demo-reset CONFIRM=yes` builds the demo the way production runs: the open and recent incidents are not written into the database. Each one is a story (`packages/demo-stories`) that the reset plants into the simulated products (the `mock-world` service); the worker ingests it through the PROD notebooks of its capability, correlates and routes it, and enrichment fills its context sections from the same products. Only the history is seeded.

| | What | How it gets there |
|---|---|---|
| **History** | Every work item numbered below 48213 (FW-REQ-31402 from 2022, the closed cases of the last 90 days, requests, reports, advisories, changes, exceptions, findings, the shift handovers that name only these), including the three stories below the live start (SEC-VUL-45518, SEC-INC-48180, SEC-INC-48198) | `vs-db seed demo`; tagged with the system tag `migrated-history` (system scope, no person). The three stories' context is planted into the mock world (products only) and the worker enriches them |
| **Live, ingested** | SEC-INC-48213 (Defender for Endpoint, VS-020 poll), SEC-INC-48235, 48240, 48243, 48262, 48263, 48267 (signals through the PROD flows) | Planted in ticket number order; before each, the owner sets the number sequence to the story's number (`ticket_numbers_start_at`), so each gets its seed number. SEC-INC-48213 is planted in two steps (its world with the Defender alert, then its medium signals once the case exists, so they join it) |
| **Live, operators** | The stories a person creates (SEC-INC-48219, the hunts, problems and vulnerabilities, the portal report SEC-RPT-48248 and its conversion SEC-INC-48249, ...) and the other work items numbered 48213 and up (`operator-extra`: SEC-RPT-48216, SEC-ADV-48251, FW-CHG-48245, ACC-REQ-48246, ...) | Their world is planted; the Playwright operators (LV-022) create them through the UI. With `OPERATORS=none` (the default until LV-022) they are listed as `waiting-operator` and their numbers are skipped |

The reset writes **`var/live-plan.json`**: every item in order with its kind, the number it must get, the planters used, the declared sections and what was seen, the target stage and values, the story's operator steps and, for the extras, the old seed's definition. It fails loudly, naming the story, when a number, a routed value, a signal disposition or a declared section is missing (the item is `failed` with its reason in the plan). A second run ends in the same state.

**Steps** (`scripts/demo_reset.sh`; `FROM=<step>` runs the rest, `ONLY=<step>` one of them):

1. `stop`: the app containers.
2. `database`: drop and create the database of `VIBESOAR_DATABASE_URL` (local only, asks for its name unless `CONFIRM=yes`), migrate, login roles. "Local" is checked on the effective connection parameters (no `host=`/`hostaddr=`/`service=` tricks), and an existing database is dropped only if it is empty or marked as a demo database (`COMMENT ON DATABASE … IS 'knots-demo'`; the reset marks every database it creates, and so does the local compose's PostgreSQL for the one it creates on a fresh volume, see the marker below).
3. `seed`: the history; the next number is 48213.
4. `world`: dev secrets (`vs-sim dev-secrets` for the connectors and the scenario token; `vs-mockworld dev-secrets --admin-file` for the mock world's admin token, which has its own file and is mounted only into the mock world and the worker), one inventory sync from the CMDB mock, 30 days of signal history (`vs-signals backfill`); an old audit checkpoint file is moved aside.
5. `capabilities` (`flows` and `connectors` are accepted names): `scripts/demo_capabilities.py` (NB-060): `capabilities/` committed to the demo content repository `var/flows-repo` by admin1 and fetched into the stack's content repository volume (`content-repo`); the shipped request notebooks (Bronze intake, Bronze requests, Act) and connector definitions version 1 in PROD (the baseline activations by KNOTS); a sync by admin1; the notebooks the live stories run on (the moved normalise flows, which keep their flow ids, the Decide and the Enrich notebooks) tested in the sandbox, deployed to TEST by admin1, **their scenario runs** passed (each in a child with a scratch database), promoted to PROD by admin2 through the gate and enabled. Then `config`: the access rules (`scripts/demo_config.py`, section 14). Both need the flow sandbox (Linux, Landlock, seccomp); when one cannot finish, the rest goes on and `make demo-capabilities` (or `make demo-config`) repeats it. Section 18 has the details.
6. `stack`: the compose stack (`--profile full`); the mock world's PROD tenant is reset to the inventory baseline with **its generated signals off**; the worker runs with **canaries off** (`VIBESOAR_CANARY_ENABLED=false`, so no canary takes a story's number) and reads a day back (`VIBESOAR_SIGNALS_LOOKBACK_MINUTES` and `VIBESOAR_DETECTION_LOOKBACK_MINUTES` 1440: the stories are scheduled to end now, the first about 15 hours ago, 31 minutes apart so they never correlate).
7. `live`: `vs-stories live` plants and verifies every item (about ten minutes). At the end the mock world is reset again with its signals **live** and every story's world is planted again at the same times (`BACKGROUND=off` keeps it quiet). In-memory state: after a restart of `mock-world`, `ONLY=live` plants the same world again at the same times (the work items exist, so no number is set).
8. `finish`: the worker recreated with the compose defaults (canaries on), readiness, `scripts/demo_capabilities.py --prod` (every Silver record notebook and Gold notebook through its life cycle, now that each promotion gets its canary, and the switches of Detection, Identity, UEBA, Firewall policy and Ticketing to `gold` through their equivalence runs; Sandbox stays `legacy`), **one UEBA scoring run** (`vibesoar.ueba.score_users`, queued with `procrastinate_defer_jobs_v1` and waited for up to 4 minutes; otherwise "Scored by KNOTS Simple UEBA" only appears at minute 17 of the next hour), `vs-audit verify`.
9. `play`: `make demo-play` (LV-022): the Playwright operators work every remaining step of every story and extra of the plan in the web app, then the shift handovers, and write `var/demo-play-report.json`; then `vs-audit verify` again. It fails on any failed step; steps **blocked** by a product rule are listed with the rule (for example the emergency firewall change, seed FW-CHG-48245, live FW-CHG-48272: its approval needs a data owner that a new change does not have yet, and A. Vogel's high-risk mail purge, above an L1 analyst's risk limit). `PLAY=no` skips this step **and** the operator turns of step 7 (the operator items wait as `waiting-operator`, their numbers are skipped). Run `make demo-play` again at any time: it skips every step already done.

**The operators and the SoD assessment (SM-012).** An access request from the portal is assessed by KNOTS Simple Identity Governance; while that decision is pending (at most 2 minutes), an approver's decision answers 409 `sod_assessment_pending`. The operators and the e2e suite (`e2e/src/sod.ts`) decide again after a wait (3 s, then up to 40 s, about 2.5 minutes in all) on exactly that reason, and never retry any other refusal.

**Which stack.** The reset reaches the API at `DEMO_API_URL`; the operators sign in on `E2E_WEB_URL` (the web app, default `http://127.0.0.1:4173`) and `E2E_API_URL` (the API and the OIDC login, default `DEMO_API_URL`). For the isolated stack: `E2E_WEB_URL=http://127.0.0.1:14173 E2E_API_URL=http://127.0.0.1:18000` (`e2e/stack/README.md`). They answer the one-time code only when Keycloak asks, so both codes on and codes off work; the e2e suite needs codes on.

**A fresh clone (AN-131).** `make docker-build`, `make docker-up`, `make demo-reset CONFIRM=yes` work in this order on a fresh clone. The one-shot `content-repo` of `make docker-up` finds no demo content repository yet (`var/flows-repo`, made by step 5): it creates the stack's content repository empty (bare, `main` without a commit), says so in its log, and the stack starts without demo content. Step 5 then commits `capabilities/` and fetches it into that same volume, as step `config` does with `config/` (`infra/content-repo/content-repo.sh`). A fetch without `var/flows-repo` fails loudly.

**The demo database marker (LR-9).** The reset drops or seeds only a database that is missing, empty or carries the comment `knots-demo`; `scripts/demo_capabilities.py`, `scripts/demo_config.py` and `vs-stories` refuse a database without it too. It refuses any URL that libpq would not connect to on `127.0.0.1`, `localhost` or `::1`. Marked are:

- every database the reset creates;
- the database the local compose's PostgreSQL creates when it initialises a fresh volume (`vibesoar`, AN-131): the image runs `infra/postgres/initdb/` only then, so `make demo-reset CONFIRM=yes` works right after `make dev` or `make docker-up` on a fresh clone. The local stacks built on `infra/docker-compose.yml` (`make db-up`, `make dev`, `make docker-up`, the isolated e2e stack, the CI job `e2e:demo`) are demo stacks by construction;
- the homelab's database, by `make homelab-up` on every start (`scripts/homelab/up.sh`); its overlay leaves the init folder out.

Never marked on their own: a database created later on the same server (`createdb`), a volume initialised before AN-131 and any other server (a bank's PostgreSQL). The reset refuses them and prints the one command that marks one, if it really is the local demo database (with your `DEMO_COMPOSE_OVERLAY` files and `DEMO_ENV_FILE` when you use them):

```sh
docker compose -f infra/docker-compose.yml --env-file .env exec -T postgres psql -U vibesoar -d postgres -c "COMMENT ON DATABASE vibesoar IS 'knots-demo'"
```

**The end-to-end run (LV-030, also the CI job `e2e:demo`):** `make demo-reset CONFIRM=yes` (with the operators and `play`), then `make e2e`, then `make demo-play` once more, which must end with 0 failed steps. Not `PLAY=no`: without the operators the 19 operator items and 14 extras (SEC-HUN-48230, SEC-VUL-48260 and 48261, SEC-ADV-48270, ...) do not exist, and SEC-INC-48213 never reaches Contained, so the suite and the demo script would miss them. The second demo-play leaves alone the items the suite closed past their stage (SEC-INC-48213 is resolved by `01-demo`).

| Knob | Default | Meaning |
|---|---|---|
| `OPERATORS` | `none` | `wait`: at each operator item the reset sets the sequence, marks the item `operator-turn` in the plan and waits (15 min) for the work item; an operator process watching the plan creates it |
| `OPERATOR_COMMAND` | `make demo-reset`: the Playwright operator `turn.op.ts` | Run per operator item (no shell; `{story}`, `{ticket}`, `{position}`, `{kind}`, `{plan}` are replaced; `KNOTS_PLAN_FILE`, `KNOTS_PLAN_POSITION`, `KNOTS_STORY`, `KNOTS_TICKET`, `KNOTS_ITEM_KIND` are set); a non-zero exit fails the reset |
| `PLAY` | `yes` | `no`: no operator turns and no `play` step (`PLAY_COMMAND`, which `make demo-reset` sets to `play.op.ts`) |
| `E2E_WEB_URL`, `E2E_API_URL` | `:4173`, `DEMO_API_URL` | The stack the operators sign in on |
| `KNOTS_DEMO_PASSWORDS_FILE` | | Lines `<login> <password>`: the operators and the e2e suite sign in with these (the homelab's generated passwords); a missing login fails. Unset: the published `local-dev-only-<login>` |
| `BACKGROUND` | `live` | The mock world's generated signals after the reset (`off`: only the stories) |
| `STACK` | `compose` | `host`: `make dev` runs the processes; the reset then leaves the app containers alone (start the worker with the variables of step 6 yourself) |
| `DEMO_ENV_FILE`, `DEMO_COMPOSE_OVERLAY`, `COMPOSE_PROJECT_NAME`, `DEMO_API_URL`, `DEMO_MOCK_WORLD_URL`, `DEMO_VAR_DIR` | `.env`, none, `knots`, `:8000`, `:8010`, `var` | Another stack, for example the isolated e2e stack (`e2e/stack/README.md`) |

The mock world's admin token lives in the compose volume `dev-secrets`; the reset copies only that entry into `var/.mock-world-admin.json` (mode 0600, git-ignored) for the run and deletes it afterwards. It is never printed. The worker's scenario runs use the ephemeral `scenario-db` service (tmpfs, compose network only) for their scratch databases, and in `http` mode a TEST tenant of the mock world; the canaries inject into its PROD tenant `prod` with the same admin client.

## 3. Install offline or air-gapped

NFR-01: the apps never call an external host at runtime. Installing needs four bundles, prepared on a connected staging machine with the **same OS and CPU architecture** and the same commit.

### 3.1 Prepare on the connected machine

```sh
git clone <repository> vibesoar && cd vibesoar
export UV_CACHE_DIR="$PWD/../bundle/uv-cache"
make setup                                   # fills the uv cache and the pnpm store
make wheelhouse                              # every Python wheel into vendor/wheels (69 MB)
uv run --with pip pip download --only-binary=:all: --dest vendor/wheels hatchling==1.32.4
make docker-build                            # knots-backend:dev and knots-web:dev

mkdir -p ../bundle
cp -a "$(pnpm store path)" ../bundle/pnpm-store                 # about 350 MB, includes Node 22.23.3
cp -a "$(uv python dir)" ../bundle/uv-python                    # the managed Python 3.13
cp ~/.local/bin/uv ../bundle/
pnpm_dir=$(dirname "$(readlink -f "$(command -v pnpm)")")         # the standalone install of section 1
mkdir ../bundle/pnpm && cp -a "$pnpm_dir/pnpm" "$pnpm_dir/dist" ../bundle/pnpm/   # its binary and dist/
tar -C .. -cf ../bundle/repo.tar vibesoar                       # includes vendor/wheels
python3 -I scripts/check_licenses.py --list-images | cut -d' ' -f2 | xargs -n1 docker pull -q
docker save $(python3 -I scripts/check_licenses.py --list-images | cut -d' ' -f2) \
  knots-backend:dev knots-web:dev | gzip > ../bundle/images.tar.gz   # see 3.3
sha256sum ../bundle/* > ../bundle/SHA256SUMS
```

Adjust `~/.local/bin/uv` if uv lives elsewhere (`command -v uv`). Transfer `bundle/` through the bank's approved media process and check `sha256sum -c SHA256SUMS` on arrival.

The images are built on the staging machine because the Dockerfiles install dependencies from the network. The build images (`python:3.13.18-slim-trixie`, `ghcr.io/astral-sh/uv:0.13.1`, `node:22.23.3-trixie-slim`, `nginxinc/nginx-unprivileged:1.31.7-alpine`) are only needed there.

### 3.2 Install on the air-gapped machine

```sh
install -m 0755 bundle/uv ~/.local/bin/uv
mkdir -p ~/.local/opt && cp -a bundle/pnpm ~/.local/opt/pnpm-12.13.0     # the same standalone pnpm, no Node
ln -sf ../opt/pnpm-12.13.0/pnpm ~/.local/bin/pnpm
mkdir -p "$(dirname "$(uv python dir)")" && cp -a bundle/uv-python "$(uv python dir)"
tar -xf bundle/repo.tar && cd vibesoar
gunzip -c ../bundle/images.tar.gz | docker load
```

Then choose one of two Python paths:

**A. Development and tests (uv cache).** This is what `make setup-offline` expects. It reproduces the locked environment exactly, including dev tools, so `make check` works offline.

```sh
export UV_CACHE_DIR="$PWD/../bundle/uv-cache"
pnpm config set store-dir "$PWD/../bundle/pnpm-store"
make setup-offline          # uv sync --locked --offline, pnpm install --frozen-lockfile --offline
```

**B. Runtime only (wheelhouse, no uv cache).** A non-editable install from `vendor/wheels`, for hosts that run the services but no tests:

```sh
uv venv --offline --python 3.13 .venv
uv pip install --offline --no-index --find-links vendor/wheels -r reports/requirements.txt
uv pip install --offline --no-index --find-links vendor/wheels --no-deps \
  ./apps/api ./apps/worker ./packages/contracts ./packages/db ./packages/policy ./packages/audit \
  ./packages/markdown ./packages/connector-sdk ./packages/connectors-mock ./packages/compliance
```

Run the tools from `.venv/bin/` (for example `.venv/bin/vs-db migrate`) or with `uv run --no-sync`. A plain `uv run` would try to re-sync the project.

Notes from testing these steps:

- `uv sync --offline --find-links vendor/wheels` does **not** work: uv resolves for every platform in the lockfile and the wheelhouse holds only Linux x86_64 wheels (it fails on `colorama` for Windows). Use path A or B.
- `make wheelhouse` does not download the build backend `hatchling`, which path B needs. That is why 3.1 downloads it separately (follow-up for the `Makefile`, see the VS-043 report).
- pnpm keeps `trustLockfile: true`, so an offline install does not need the registry to re-check the release age of locked packages. CI re-checks the whole lockfile with `--no-trust-lockfile` (ADR 0008).

### 3.3 Third-party images: pins, licences and the source offer (ADR 0026)

The stack runs third-party server images unmodified, each as a service of its own: PostgreSQL, Keycloak, OpenBao (opt-in, section 8.4) and, in the homelab kit, Caddy. Each is pinned by version **and** digest (`name:version@sha256:...`) in every compose file of `infra/` and `e2e/stack/`, and listed in `licenses-allowlist.toml` under `[images]` with its main program, that program's licence, the date reviewed and a reason. `python3 -I scripts/check_licenses.py --images` fails for an image that is not listed or not pinned to the listed digest (the CI job `licenses` runs it with the package check). `make images-sbom` (CI: `sbom:images`) writes one CycloneDX SBOM per image into `reports/sbom-image-<name>.cdx.json`, a scan of the pinned digest by syft 1.55.0.

**The digests** are those of the multi-platform index, read from the registry without pulling: `docker buildx imagetools inspect <image>:<version>` (the `Digest:` line), or the `Docker-Content-Digest` header of `GET /v2/<repository>/manifests/<version>` with the index media types accepted. Docker then picks the platform's image from the index, so one pin serves amd64 and arm64.

**An upgrade is a reviewed change** (change ticket, four-eyes), in this order:

1. Read the new version's release notes and its licence. If the main program's licence is not on the allowlist, or is one of ADR 0026 I3 (AGPL, SSPL, BUSL, the Elastic License, Commons Clause, non-commercial or field-of-use limits, commercial terms), stop: that needs a decision of the user and Legal, never a list entry.
2. Read the new digest from the registry as above. Pick a release at least two weeks old (NFR-10).
3. Write the version and the digest into `[images]` and into every compose file at once, and set `reviewed` to the day of the review. `scripts/check_licenses.py --images` must pass.
4. Run `make images-sbom` and compare the licences of the new SBOM with the old one. The reviewer reads every licence outside the allowlist (bundled packages and libraries may carry any open-source licence, ADR 0026 I2) and records anything that falls under I3 before the digest changes. `LicenseRef-*` and `NOASSERTION` entries are recorded, not blocking.
5. Keep the SBOMs with the change ticket.

**Distribution and the air gap (ADR 0026 I5).** The demo and a bank's own deployment pull the images from the vendor's registry, or from the bank's mirror of it, so KNOTS distributes nothing. An **offline bundle for an air-gapped site that carries the images** (`images.tar.gz` in 3.1) **is distribution**: the bundle then also carries, or offers in writing, the corresponding source of the copyleft packages in those images, namely the Alpine `aports` and package sources at the pinned version (PostgreSQL, OpenBao and Caddy are Alpine based; Keycloak is based on Red Hat UBI, whose source RPMs Red Hat publishes) and the upstream source of each main program at its tag. The simplest form is a written offer in the bundle (`SOURCE-OFFER.txt`, naming each image, version and digest, valid for three years) plus the SBOMs of `make images-sbom`, which name every package and version.

## 4. Run the stack

### 4.1 Host processes (the demo setup)

```sh
VIBESOAR_DETECTION_SIMULATOR=sec-inc-48213 make dev
```

`make dev` runs `make db-up`, `vs-db migrate`, `make db-roles` (the login roles of section 6), then on the host: the API (`:8000`), the worker (`:8001`), the activity consumer (`python -m vibesoar_api.activity`), the identity reconciler (`python -m vibesoar_api.identity`), the audit writer (`vs-audit append --follow`) and the web dev server (`:5173`). Ctrl+C stops them all. The API, worker, consumer and reconciler connect as `vibesoar_app`, the audit writer as `vibesoar_audit` (`VIBESOAR_APP_DATABASE_URL`, `VIBESOAR_AUDIT_DATABASE_URL` in `.env`); only migrations and the seed use the owner.

- The web dev server runs with `VITE_API_MOCKS=false`, so the app calls the real API through the dev server's `/api` proxy. For UI work without a backend run `pnpm --filter @vibesoar/web dev` alone: MSW then answers every request with the contract fixtures.
- `VIBESOAR_DEMO_CONNECTORS=mock` (the default of `make dev` and compose) registers the twelve mock connectors in the API (catalog, connector health, JIT access, firewall) and in the worker (actions, enrichment, UEBA, detection). Set it to `none` to run without connectors.
- `VIBESOAR_DETECTION_SIMULATOR=sec-inc-48213` makes the worker load the twelve mock connectors and replay the SEC-INC-48213 timeline once at start, so the Defender alert becomes an incident in SOC L1.

Health: `curl http://127.0.0.1:8000/healthz`, `/readyz`, and `http://127.0.0.1:8001/readyz` (the worker answers 503 until the schema exists). The API serves `/openapi.json`. Swagger UI and ReDoc are disabled because they load assets from a CDN (NFR-01).

- **Mock tokens.** Every mock authenticates like its product: it reads `<connector id>/api-token` from the development secrets provider (`VIBESOAR_DEV_SECRETS_FILE`). `make setup` and `make dev` run `make dev-secrets` (`uv run vs-sim dev-secrets`), which adds a random local-only token per mock to the git-ignored `secrets/dev-secrets.json` and keeps every other entry. In containers the one-shot service `dev-secrets` writes them into the named volume `dev-secrets`, mounted read-only into the API and the worker. Without the tokens every connector call fails with `SecretNotFoundError` and all context sections are degraded.
- **The seeded world.** In mock mode the API and the worker each build the mocks with the demo seed's world (`build_demo_suite`): the baseline plus the SEC-INC-48213 timeline replayed at the seed's times (mail at 07:31 UTC on 27 Oct 2026, alert 07:39, isolation 07:39:45). Enrichment, actions (mail purge, block indicator) and JIT access on the seeded incident therefore see its mails, flows on rule #88 and the isolated laptop. Mocks are in memory per process: an action run by the worker changes only the worker's mocks.
- **No duplicate incident.** Detection knows the seeded Defender alert (`SEEDED_ALERTS`) and treats it as a duplicate while `SEC-INC-48213` exists, also with the simulator on. Without the seed, the simulator creates the incident from `ticket_number_seq` (50000 on a fresh database).

### 4.2 Built web app with the production CSP

```sh
pnpm --filter @vibesoar/web build
VIBESOAR_AUTH_WEB_BASE_URL=http://127.0.0.1:4173 uv run python -m vibesoar_api   # in its own terminal
pnpm --filter @vibesoar/web preview      # http://127.0.0.1:4173, /api is proxied to :8000
```

Use this for Lighthouse and ZAP ([section 11](#11-manual-checks-lighthouse-and-owasp-zap)). Port 4173 is also used by the web container, so stop that first.

### 4.3 Containers

```sh
make docker-build
make docker-up        # migrate, api, worker, activity-consumer, audit-writer, web on :4173
make docker-down
```

The stack runs `migrate`, then `db-roles` (`vs-db login-roles`), then the API, worker, activity consumer, identity reconciler and audit writer, each with its own login, and the web container on `:4173`, whose nginx proxies `/api/` to the API (same origin, so cookies and the CSP work unchanged). Keycloak runs with `KC_HOSTNAME=http://127.0.0.1:8080`, so the issuer is the browser's URL; the API container sets `VIBESOAR_OIDC_INTERNAL_URL=http://keycloak:8080` for discovery, token and key calls. The OIDC callback stays `http://127.0.0.1:8000/api/v1/auth/callback` (the realm's redirect URI); after login the browser lands on `:4173`.

Opt-in, `KNOTS_OPENBAO=full` with `KNOTS_SECRETS_PROVIDER=vault`: the services `openbao` (OpenBao 2.7.2, no published port) and `openbao-bootstrap` join the stack, and the worker reads its connector secrets from OpenBao instead of the dev file (section 8.4, `infra/openbao/README.md`).

### 4.4 Sign in

Open `http://127.0.0.1:8000/api/v1/auth/login?returnTo=/queues/mine` in Chrome or Firefox and sign in with a user from `infra/keycloak/README.md`: password `local-dev-only-<user>`, then the one-time code. To get the current code for a demo user without a phone:

```sh
python3 -c 'import base64,hmac,hashlib,struct,sys,time;s=sys.argv[1];k=base64.b32decode(s+"="*(-len(s)%8));h=hmac.new(k,struct.pack(">Q",int(time.time())//30),hashlib.sha1).digest();o=h[-1]&15;print("%06d"%((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000))' NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNOJVWK3DMMVZA
```

The argument is the base32 seed from `infra/keycloak/README.md` (above: `rkeller`). `oathtool --totp -b <seed>` gives the same code.

On a developer laptop you can skip the code: `make dev-mfa-off` (then restart the API), and `make dev-mfa-on` to restore it. Details and the safety limits are in `infra/keycloak/README.md`.

Without a session (or after it expired) any page sends the browser to this login and back to the page afterwards. Always use `127.0.0.1`, never `localhost`: the cookies and the Keycloak redirect URI use `127.0.0.1`. Use a private window per user to show two people at once (requester and approver).

Sessions live in the API process memory (`InMemorySessionStore`). Restarting the API signs everybody out.

### 4.5 Moving an install to the knots project

Until OS-014 the compose project of `infra/docker-compose.yml` was called `vibesoar`. It is `knots` now, so its containers (`knots-postgres-1`, ...), network (`knots_default`) and volumes (`knots_pgdata`, ...) carry the product's name, and the images built here are `knots-backend:dev`, `knots-web:dev`, `knots-editor:dev` and `knots-editor-egress:dev`. Inside them nothing changed: the database is still `vibesoar`, with the same roles, settings and Keycloak realm.

Compose finds a project's volumes by the project's name, so an install from before OS-014 would start `knots` on empty volumes. `make db-up` and `make docker-up` (and so `make dev`) run `scripts/knots_move/check.sh` first:

| Found | What happens |
|---|---|
| containers of `vibesoar` running | refused: run the move below |
| volumes of `vibesoar`, no `knots_pgdata` | refused: run the move below, or `KNOTS_IGNORE_OLD_PROJECT=1 make dev` to start `knots` empty (the old volumes stay) |
| volumes of `vibesoar` and `knots_pgdata` | a note: the old volumes are still there |
| nothing of `vibesoar`, or no Docker daemon | nothing |

The move, once per install, by its owner:

```sh
scripts/knots_move/move.sh          # prints what it stops and copies, then asks for "knots"
make dev                            # or make docker-up: knots on the copied volumes
```

The script refuses when the `knots` project already has a container or one of the target volumes. It stops the running `vibesoar` containers (they are kept, stopped), then copies each `vibesoar_<v>` into `knots_<v>` with the same driver and labels, without network, in the pinned PostgreSQL image of the compose file, which it never pulls. It compares owner, mode, type, link target and SHA-256 of every file of each copy with its source. It removes nothing. If a copy fails, the volumes it created stay for inspection, and it names them: remove them before running it again.

Once `knots` is checked (sign in, the tickets are there, `uv run vs-audit verify`), remove the old project. The script prints these commands and never runs them:

```sh
docker compose -p vibesoar down     # the stopped containers and the old network
docker volume rm vibesoar_pgdata vibesoar_dev-secrets ...   # the list the script printed
```

An isolated stack (`e2e/stack/`, its own project such as `knots-e2e`) and the homelab (`knots-homelab`, `docs/homelab.md`) had their own project names before and need no move. Their images are `knots-backend:<tag>` and `knots-web:<tag>`: an isolated stack builds them on its next `--profile full build`.

## 5. Configuration

Every setting is an environment variable with the `VIBESOAR_` prefix. Each process also reads `.env` from its working directory. `.env.example` holds only the three local values (database password, database URL and Keycloak admin password).

**Never put a password into a URL that appears in a process list.** In production, put `VIBESOAR_DATABASE_URL` into the service environment (systemd `EnvironmentFile=` with mode 0600, or a container secret), not on a command line.

### Core

| Variable | Default | Used by | Meaning |
|---|---|---|---|
| `VIBESOAR_DATABASE_URL` | `postgresql://vibesoar@127.0.0.1:5432/vibesoar` | every process | PostgreSQL URL. Use a different login per process type ([section 6](#6-database-roles-and-row-level-security)) |
| `VIBESOAR_DB_PASSWORD` | `.env` | docker compose | Password of the owner `vibesoar` in the container |
| `VIBESOAR_APP_DB_PASSWORD`, `VIBESOAR_WORKER_DB_PASSWORD`, `VIBESOAR_AUDIT_DB_PASSWORD` | `.env` (`local-dev-only`) | `vs-db login-roles`, `make dev`, compose | Passwords of the `vibesoar_app`, `vibesoar_worker` and `vibesoar_audit` logins |
| `VIBESOAR_APP_DATABASE_URL`, `VIBESOAR_WORKER_DATABASE_URL`, `VIBESOAR_AUDIT_DATABASE_URL` | `.env` | `make dev` | Passed as `VIBESOAR_DATABASE_URL` to the API processes, to the worker and to the audit writer |
| `VIBESOAR_OIDC_INTERNAL_URL` | unset | API | Back-channel base URL of the IdP (compose: `http://keycloak:8080`); https, a local host or a single-label container name |
| `VIBESOAR_DEMO_CONNECTORS` | `none` (`mock` in `make dev` and compose) | API, worker | Demo only: register the mock connectors |
| `VIBESOAR_KEYCLOAK_ADMIN_PASSWORD` | `.env` | docker compose | Keycloak bootstrap admin |
| `VIBESOAR_API_HOST`, `VIBESOAR_API_PORT`, `VIBESOAR_API_RELOAD` | `127.0.0.1`, `8000`, `false` | API | Bind address, port, auto-reload (dev only) |
| `VIBESOAR_WORKER_HEALTH_HOST`, `VIBESOAR_WORKER_HEALTH_PORT` | `127.0.0.1`, `8001` | worker | Health endpoint |
| `VIBESOAR_WORKER_RETRY_SECONDS` | `5.0` | worker | Wait before retrying the database at start |
| `VIBESOAR_DEV_SECRETS_FILE` | `secrets/dev-secrets.json` (compose: `/run/vibesoar/secrets/dev-secrets.json`) | API, worker, `vs-sim dev-secrets` | Development secrets provider file (git-ignored), holds the mocks' local-only `<id>/api-token` (`make dev-secrets`). With `VIBESOAR_SECRETS_PROVIDER=vault` or `azure-key-vault` the worker's connectors read an external provider instead (section 8.4) |
| `VIBESOAR_SECRETS_PROVIDER` | `file` | worker | `file`, `vault` (HashiCorp Vault, OpenBao) or `azure-key-vault`: where the worker's connectors read their credentials. Settings of each provider in section 8.4 |
| `VIBESOAR_TEST_DATABASE_URL`, `VIBESOAR_REQUIRE_DB` | unset | tests | Server for throwaway test databases. `1` makes missing PostgreSQL a failure (CI) |
| `VITE_API_MOCKS` | mocks on | web dev server | `false` sends `/api` to the real API |

### Authentication (`vibesoar_api.auth`)

| Variable | Default | Meaning |
|---|---|---|
| `VIBESOAR_OIDC_ISSUER` | `http://127.0.0.1:8080/realms/vibesoar` | Issuer. https is required except on 127.0.0.1 or localhost (NFR-09) |
| `VIBESOAR_OIDC_CLIENT_ID` | `vibesoar` | Public client with PKCE in the demo |
| `VIBESOAR_OIDC_CLIENT_SECRET` | unset | Only for a confidential client |
| `VIBESOAR_OIDC_REDIRECT_URI` | `http://127.0.0.1:8000/api/v1/auth/callback` | Must match the Keycloak client |
| `VIBESOAR_OIDC_POST_LOGOUT_REDIRECT_URI` | `http://127.0.0.1:5173/` | Unused since GP-003 (back-channel sign-out), still validated |
| `VIBESOAR_AUTH_IDP_LOGOUT_TIMEOUT_SECONDS` | `3` | Sign-out waits this long for the IdP to end its SSO session |
| `VIBESOAR_OIDC_SCOPES` | `openid profile email` | |
| `VIBESOAR_OIDC_ALGORITHMS` | `["RS256","PS256","ES256"]` | Accepted ID token algorithms |
| `VIBESOAR_OIDC_HTTP_TIMEOUT_SECONDS`, `VIBESOAR_OIDC_CLOCK_SKEW_SECONDS` | `10`, `60` | |
| `VIBESOAR_AUTH_MFA_AMR_VALUES` | `["otp","mfa","hwk","swk"]` | `amr` values that count as MFA |
| `VIBESOAR_AUTH_MFA_ACR_VALUES` | `["mfa"]` | `acr` values that count as MFA |
| `VIBESOAR_AUTH_SESSION_IDLE_SECONDS`, `VIBESOAR_AUTH_SESSION_ABSOLUTE_SECONDS` | `900`, `28800` | 15 min idle, 8 h absolute (NFR-03) |
| `VIBESOAR_AUTH_LOGIN_TIMEOUT_SECONDS`, `VIBESOAR_AUTH_MAX_PENDING_LOGINS` | `600`, `10000` | Login state lifetime and cap |
| `VIBESOAR_AUTH_WEB_BASE_URL` | `http://127.0.0.1:5173` | Where the browser lands after login |

### Just-in-time access (`VIBESOAR_ACCESS_*`)

| Variable | Default | Meaning |
|---|---|---|
| `STEP_UP_MAX_AGE_SECONDS` | `300` (30 to 900) | How old a step-up may be for connect, extend, approve |
| `SWEEP_INTERVAL_SECONDS` | `15` (max 30) | Revocation sweep, so a resolved ticket loses its sessions within one minute |
| `APPROVAL_TIMEOUT_MINUTES` | `30` | Undecided requests expire |
| `ACTIVATION_GRACE_MINUTES` | `5` | Sessions stuck in `activating` are ended |
| `REVOCATION_LOOP` | `true` | `false` only where another process calls `sweep()` as often |
| `REQUESTS_PER_MINUTE` | `10` | Connects and extends per user |

### Worker modules

| Variable | Default | Meaning |
|---|---|---|
| `VIBESOAR_DETECTION_SIMULATOR` | unset | `sec-inc-48213` loads the mocks and replays the scenario once at start |
| `VIBESOAR_DETECTION_DEFAULT_PROVIDER` | `defender-endpoint` | Used when `step_providers` names none |
| `VIBESOAR_DETECTION_WINDOW_MINUTES`, `_LOOKBACK_MINUTES`, `_POLL_SECONDS`, `_CORRELATION_KINDS` | `30`, `120`, `2`, device and user | Correlation |
| `VIBESOAR_ENRICHMENT_BUDGET_SECONDS` | `12` | Upper bound for one enrichment run |
| `VIBESOAR_ENRICHMENT_PIVOT_WAIT_SECONDS` | `4` | |
| `VIBESOAR_ENRICHMENT_MAX_AGE_DAYS` | `30` | |
| `VIBESOAR_ENRICHMENT_RETRY_DEGRADED_SECONDS` | `300` | |
| `VIBESOAR_ENRICHMENT_SWEEP_LIMIT` | `50` | |

### Compliance

| Variable | Default | Meaning |
|---|---|---|
| `VIBESOAR_COMPLIANCE_DATA_DIR` | shipped demo data | Directory with `frameworks/` and `regimes/`. Changes apply on the next request, without a restart. **Compliance must validate the regime data before production use** (`validated: true` in the bank's own copy) |

### Audit (`VIBESOAR_AUDIT_*`)

| Variable | Default | Meaning |
|---|---|---|
| `CHAIN_ID` | `vibesoar-dev` | Set once per deployment and never change it: it is bound into the genesis hash |
| `CHECKPOINT_FILE` | unset | Signed checkpoint file outside the database. Set it in production |
| `CHECKPOINT_KEY_REF` | `audit/checkpoint-hmac-key` | Secrets provider reference of the HMAC key (at least 32 bytes) |
| `SECRETS_FILE` | `secrets/dev-secrets.json` | Development secrets provider file |
| `DB_ROLE` | `audit_append` | Role the writer switches to with `SET LOCAL ROLE` |
| `BATCH_SIZE` | `500` | |
| `EXPORT_FORMAT`, `EXPORT_TARGET` | `jsonl`, `-` | Defaults for `vs-audit export` |
| `SYSLOG_HOSTNAME`, `TLS_CA_FILE` | host name, system store | Syslog HOSTNAME and CA bundle for `tls://` |

Security headers, CORS and rate-limit settings: see `apps/api/src/vibesoar_api/security/README.md`.

## 6. Database roles and row level security

Migration `0002` creates three `NOLOGIN` group roles, migration `0010` a fourth, `vibesoar_owner`, which owns every table, view, sequence, function and type. A deployment creates its own login roles and grants them membership:

| Group role | May | Who logs in with it |
|---|---|---|
| `app_rw` | Read and write the business tables and sequences, insert into `outbox`, set `outbox.activity_processed_at` | API, worker, activity consumer, identity reconciler |
| `audit_append` | `INSERT` and `SELECT` on `audit_log`, read `outbox`, set `outbox.audit_processed_at` | Audit writer, `vs-audit` |
| `readonly` | `SELECT` on every table except `secrets_ref`; sees nothing in `action_runs`, `access_sessions` and `outbox` (forced RLS, no policy) | Reporting, read replicas |
| `vibesoar_owner` | Owns the schema objects; filtered by forced RLS like everybody else | Nobody: the migration login is a member and acts as it (`SET LOCAL ROLE`) |

The migration login (runs `vs-db migrate` and `vs-db seed`) is a separate account, a member of `vibesoar_owner` and of `app_rw` (the seed writes as `app_rw`, see below). Nothing else uses it. In the Docker image it is the bootstrap superuser `vibesoar`.

### Forced row level security (migration 0010)

Row level security is **enabled and forced** on `tickets`, `activity_entries`, `activity_entry_versions` (migrations `0004`, `0006`, ADR 0004), `action_runs`, `access_sessions` and `outbox` (`0010`). Forced means the owner is filtered too. Only superusers and roles with `BYPASSRLS` are not; no service may use one (the role check refuses it, `dbRole: fail`).

- `tickets` and the activity tables follow `vibesoar.max_classification` and `vibesoar.ticket_grants` (set per transaction for the signed-in person).
- `action_runs` and `access_sessions` have one policy for `app_rw`: a row is visible and writable when its ticket is.
- `outbox`: `app_rw` appends what the append check allows (migration `0040`, `vibesoar_db.outbox`: outside system scope only for visible tickets and the declared actor, the system kinds only from the registered system writer, see below; inserts never use `RETURNING`); it reads and marks the events of visible tickets, and events without a ticket only in **system scope** (`vibesoar.system_scope = 'on'`). KNOTS' own writers set it (activity consumer, worker, identity reconciler, access sweeps, seeds; `vibesoar_db.rls`), never a request on behalf of a person. `audit_append` reads and marks every event.
- `vs-db migrate` runs every revision after `0010` under `SET LOCAL ROLE vibesoar_owner`; the migration login must be a member (it fails otherwise). `0010` itself creates the role once, which needs `CREATEROLE`; without it, create `vibesoar_owner` (`NOLOGIN`) beforehand and grant it to the migration login.
- `vs-db seed` writes as `app_rw` in system scope (`SET LOCAL ROLE app_rw`), because the owner has no policy on the ticket-scoped tables. The migration login must be allowed to set that role.

### Create the login roles

Locally `make db-roles` (or `uv run vs-db login-roles`) does this idempotently with the passwords from `VIBESOAR_APP_DB_PASSWORD`, `VIBESOAR_WORKER_DB_PASSWORD` and `VIBESOAR_AUDIT_DB_PASSWORD`; it creates or updates `vibesoar_app`, `vibesoar_worker` and `vibesoar_audit` as `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS` members of their group, and registers `vibesoar_worker` as the outbox's system writer (below). In a bank deployment run it, or the SQL below, as the owner after `vs-db migrate`, with your own passwords from the bank's vault:

```sql
CREATE ROLE vibesoar_app    LOGIN PASSWORD '<from the vault>' IN ROLE app_rw;
CREATE ROLE vibesoar_worker LOGIN PASSWORD '<from the vault>' IN ROLE app_rw;
-- In every database of the deployment (the list is per database, the logins per cluster):
INSERT INTO outbox_system_logins (login) VALUES ('vibesoar_worker') ON CONFLICT DO NOTHING;
CREATE ROLE vibesoar_audit  LOGIN PASSWORD '<from the vault>' IN ROLE audit_append;
CREATE ROLE vibesoar_read   LOGIN PASSWORD '<from the vault>' IN ROLE readonly;
-- The migration login: owner membership for DDL, app_rw for the seed. Never a service.
CREATE ROLE vibesoar_migrator LOGIN PASSWORD '<from the vault>' IN ROLE vibesoar_owner, app_rw;
-- None of the service logins may be SUPERUSER or BYPASSRLS or own a table:
SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname LIKE 'vibesoar_%';
```

`vibesoar_owner` must exist before the migrator is created; on a new cluster run `0010` once as an administrator (or `CREATE ROLE vibesoar_owner NOLOGIN` first).

Locally, through the container: `docker compose -f infra/docker-compose.yml --env-file .env exec -T postgres psql -U vibesoar -d vibesoar`.

Then point each process at its login:

| Process | `VIBESOAR_DATABASE_URL` user |
|---|---|
| `vs-db migrate`, `vs-db seed` | migration login (member of `vibesoar_owner` and `app_rw`) |
| backup job (`pg_dump`) | `vibesoar_backup` ([section 7](#7-backup-and-restore)) |
| API (`python -m vibesoar_api`), activity consumer, identity reconciler | `vibesoar_app` |
| worker (`python -m vibesoar_worker`) | `vibesoar_worker` |
| audit writer (`vs-audit append --follow`), `vs-audit verify`, `export`, `checkpoint` | `vibesoar_audit` |

Tested with migration 0010 on an empty database (migrate, `vs-db seed demo` twice, `vs-db login-roles`), every process with its login and `VIBESOAR_SECURITY_DB_ROLE_CHECK=strict` (`/readyz` `dbRole: ok`): the worker with the simulator created the incident, the activity consumer wrote its notes, a comment (login with password and TOTP) and the login event became activity and audit records, and `vs-audit verify` passed. Earlier: the API (`/me`, `/queues`, `/tickets`), the worker, the activity consumer and the reconciler run as an `app_rw` member. The audit commands run as an `audit_append` member. An `app_rw` login cannot run the audit writer (`permission denied to set role "audit_append"`), which is the intended separation. `vs-db current` needs the owner, because only the owner reads `alembic_version`.

`make dev` and `infra/docker-compose.yml` pass these logins per process.

### The worker's login: the outbox's system writer (FT-081)

The system event kinds (`action_run.succeeded` and `failed`, `playbook.*`, `detection.alert_attached`, the canary and Bronze seal records; `vibesoar_db.outbox`) are what a forger would want most. Migration `0040` lets them into the outbox only in system scope, and, once `outbox_system_logins` lists a login, only from a listed login (`session_user`, which `SET ROLE` does not change) or a member of the owner role (migrations, seeds). `vs-db login-roles` lists `vibesoar_worker` and nothing else, so from then on the API's login `vibesoar_app` is refused a system kind even in system scope: code execution in the API can no longer write that a connector action ran or a playbook step passed. The API's login must never be listed. The worker's login has the same rights as the API's otherwise: a member of `app_rw` (row level security applies), no owner rights, no `BYPASSRLS`; the role check (`dbRole`) treats it like every `app_rw` service.

Check a database (as the owner): `SELECT login FROM outbox_system_logins;` lists `vibesoar_worker` only. The list is per database, the logins per cluster: run `vs-db login-roles` (or the `INSERT` above) in every database of the deployment, including a restored one.

**Upgrading to this release:**

- `make dev`: nothing to do; `make db-roles` (part of `make dev`) creates the login. An older `.env` without `VIBESOAR_WORKER_DB_PASSWORD` gets the `local-dev-only` default (`.env.example`).
- Compose (`infra/docker-compose.yml`, the e2e stack): the `db-roles` service creates it on `up`; the worker connects as `vibesoar_worker`.
- The homelab: run `make homelab-init` **before** `make homelab-up`. It generates the new `VIBESOAR_WORKER_DB_PASSWORD` into `infra/homelab/.env.homelab` and keeps every other secret; until then every homelab command stops with `VIBESOAR_WORKER_DB_PASSWORD ... run make homelab-init` (the overlay never takes the base file's published default). Section 7 of `docs/homelab.md` already runs `make homelab-init homelab-build homelab-up`; `make homelab-check-secrets` afterwards reports no `local-dev-only` value. The upgrade's deploy script needs no secret value: run without a terminal (`nohup`, a log file), `homelab-init` prints only the names of the new secrets and their 0600 files, never a value, and refuses `SHOW_SECRETS=yes` (AN-056, NFR-08). The operator reads a new demo password or one-time code seed from `infra/homelab/secrets/demo-users.txt` or `demo-totp.txt` (mode 0600), not from the log.
- A bank deployment: create `vibesoar_worker` with a password from the vault, register it (SQL above), point the worker at it, then restart the worker. Until the worker has switched, keep it on its old login and do not register: a registered login that the worker does not use stops every system kind (the worker's action results and playbook steps fail with `row-level security` errors) until it does.

### Further database protections

- `audit_log` rejects `UPDATE`, `DELETE` and `TRUNCATE` for every role, including the owner (trigger).
- `app_rw` cannot delete outbox rows or mark them audited (migration `0007`).
- `activity_entry_versions` is append-only for `app_rw` (migration `0006`).
- Lowering a ticket's classification is blocked by a trigger unless an approved reclassification set `vibesoar.reclassify_approved` (migration `0005`).
- `secrets_ref` holds references only. Secret values are never stored in the database (NFR-08).
- Encryption at rest is delegated to PostgreSQL storage and the disk (NFR-09): put the data directory on an encrypted volume (LUKS or the storage array's encryption), and encrypt backups ([section 7](#7-backup-and-restore)).

## 7. Backup and restore

Back up three things together. The audit evidence is only complete with all three:

1. **The database**, including `audit_log` and `outbox`.
2. **The signed checkpoint file** (`VIBESOAR_AUDIT_CHECKPOINT_FILE`). It lives outside the database on purpose. Store its backup apart from the database backup, in a place that database administrators cannot write.
3. **The secrets provider content**: the checkpoint HMAC key (all versions still needed for verification) and the connector secrets. Back these up with the vault's own procedure, never together with the database dump.

Roles are cluster-wide and not part of `pg_dump`. Keep the role script from [section 6](#6-database-roles-and-row-level-security) under change control, or dump it with `pg_dumpall --roles-only --no-role-passwords`.

### The backup role

Since migration `0010` row level security is forced, so `pg_dump` with any service or migration login refuses to dump (`query would be affected by row-level security policy`) instead of writing an incomplete backup. Backups use a dedicated login with `BYPASSRLS`, used by the backup job only, with its password from the vault:

```sql
CREATE ROLE vibesoar_backup LOGIN PASSWORD '<from the vault>'
    NOSUPERUSER BYPASSRLS NOCREATEROLE NOCREATEDB IN ROLE readonly;
GRANT SELECT ON secrets_ref TO vibesoar_backup;                      -- readonly lacks it on purpose
GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO vibesoar_backup;   -- sequence positions
```

It may read everything, CID included, so treat it like the DBA accounts: PAM, session recording, no interactive use. Never grant it to a service login; the role check flags a service that is a member of a `BYPASSRLS` role (`privileged_membership`). Run the grants again after a migration that adds a sequence or a table that `readonly` may not read. Restores run as the cluster administrator, because the restored objects belong to `vibesoar_owner` and `COPY` into forced tables needs to bypass RLS.

### Backup

```sh
# 1. A signed checkpoint right before the dump, so the dump's head is anchored
uv run vs-audit checkpoint          # as vibesoar_audit
# 2. Consistent dump (custom format), written on the database host
docker compose -f infra/docker-compose.yml --env-file .env exec -T -e PGPASSWORD postgres \
  pg_dump -h 127.0.0.1 -U vibesoar_backup -d vibesoar -Fc -f /tmp/vibesoar-$(date -u +%Y%m%dT%H%M%SZ).dump
docker compose -f infra/docker-compose.yml --env-file .env cp postgres:/tmp/vibesoar-<stamp>.dump ./backup/
# 3. Copy the checkpoint file, then encrypt both before they leave the host
cp "$VIBESOAR_AUDIT_CHECKPOINT_FILE" ./backup/checkpoints-<stamp>.jsonl
```

Production adds continuous WAL archiving (point-in-time recovery) with the bank's PostgreSQL tooling. The procedure below then applies to the point in time you restore to.

### Restore

```sh
# 1. Stop every writer: API, worker, activity consumer, audit writer, reconciler (make docker-down or Ctrl+C on make dev)
# 2. Restore into an empty database
docker compose -f infra/docker-compose.yml --env-file .env exec -T postgres psql -U vibesoar -d postgres \
  -c "CREATE DATABASE vibesoar_restored"
docker compose -f infra/docker-compose.yml --env-file .env exec -T postgres \
  pg_restore -U vibesoar -d vibesoar_restored --exit-on-error /tmp/vibesoar-<stamp>.dump
#    (on a new cluster create the roles first, section 6: the objects belong to vibesoar_owner)
# 3. Recreate the login roles if the cluster is new (section 6)
# 4. Verify the chain before anything writes again (see below)
# 5. Point VIBESOAR_DATABASE_URL at the restored database and start the processes
```

The append-only trigger does not block the restore, because `pg_restore` only inserts.

### Audit checkpoints after a restore

`vs-audit verify` compares the restored chain with every checkpoint in `VIBESOAR_AUDIT_CHECKPOINT_FILE`. It **fails by design** when the checkpoint file is newer than the backup: the newest records are missing (`head is behind a checkpoint`), or the restored database has already written new records with the same sequence numbers (`record seq N differs from the trusted hash; the chain was rewritten`). Each `verify`, `export` and `checkpoint` writes its own audit record, so even a first verification moves the head.

That failure is the evidence that records were lost. Handle it as an incident, never by editing the checkpoint file:

1. **Before any process writes**, verify against the checkpoints that the backup covers. `checkpoints-upto.jsonl` keeps the checkpoint lines with `seq` up to the restored head, unchanged. Get the head with `SELECT max(seq) FROM audit_log` as the owner:

   ```sh
   python3 -c 'import json,sys; [print(l,end="") for l in open(sys.argv[1]) if l.strip() and json.loads(l)["seq"]<=int(sys.argv[2])]' \
     "$VIBESOAR_AUDIT_CHECKPOINT_FILE" <restored head seq> > checkpoints-upto.jsonl
   uv run vs-audit verify --checkpoints checkpoints-upto.jsonl
   ```

   Exit 0 means the restored chain is intact up to the backup.
2. Archive the old checkpoint file read-only (`chmod 0400`, keep it with the incident) and set `VIBESOAR_AUDIT_CHECKPOINT_FILE` to a new file. Run `vs-audit checkpoint` once the writers run again.
3. Record the gap in an incident ticket: the sequence range between the restored head and the last old checkpoint, and the time window. The SIEM still holds the exported records of that range ([section 10](#10-audit-trail-verify-and-export-to-the-siem)). They are canonical JSON plus hash, so internal audit can check them against the old checkpoints.
4. Outbox events after the backup are lost as well, so the activity feed has the same gap. Products changed in that window (firewall, directory, PAM) are re-read: run a firewall rulebase import and the identity reconciler.

Tested on this commit: dump, restore into an empty database, `verify` exit 0 with the backup's checkpoints. With 0010: `pg_dump` as `vibesoar_backup` (role as above) and `pg_restore` as the administrator into an empty database; the restored tables keep `vibesoar_owner` and forced RLS. After a newer checkpoint, `verify` on the restored copy fails with exit 1 as described, and step 1 passes again.

There is no tool to re-import lost records from the SIEM into `audit_log`. That would be a follow-up.

## 8. Key rotation

Plan every rotation as a change ticket (KNOTS `SVC-REQ`, or the bank's change process during an outage) with four-eyes approval.

### 8.1 Audit checkpoint HMAC key

A checkpoint carries no key id, and `verify` checks one checkpoint file with one key. So each key version has its own checkpoint file, and the old key must stay available, read-only, for as long as its checkpoints must be verifiable (the audit retention, by default 10 years).

```sh
# 1. Seal the current file with the current key: exit 0 expected
uv run vs-audit verify
# 2. Store the new key (at least 32 random bytes) under a new reference in the secrets provider,
#    for example audit/checkpoint-hmac-key-2027. Keep the old reference, make it read-only.
# 3. Switch reference and file together, then sign the head with the new key
export VIBESOAR_AUDIT_CHECKPOINT_KEY_REF=audit/checkpoint-hmac-key-2027
export VIBESOAR_AUDIT_CHECKPOINT_FILE=/var/lib/vibesoar/audit-checkpoints-2027.jsonl
uv run vs-audit checkpoint
uv run vs-audit verify
# 4. Archive the old file (chmod 0400). To verify it later:
VIBESOAR_AUDIT_CHECKPOINT_KEY_REF=audit/checkpoint-hmac-key \
  uv run vs-audit verify --checkpoints /var/lib/vibesoar/audit-checkpoints.jsonl
```

Verifying the old file with the new key fails with `signature invalid`. That is expected, not tampering. Update the schedule (cron or systemd timer) and the audit writer's environment in the same change. Never change `VIBESOAR_AUDIT_CHAIN_ID`.

Tested on this commit with the development secrets provider. In development, the provider is a JSON file `{"<reference>": "<value>"}`, mode 0600, git-ignored:

```sh
umask 077; mkdir -p secrets
python3 -c 'import json,os,secrets; p="secrets/dev-secrets.json"; d=json.load(open(p)) if os.path.exists(p) else {}; d["audit/checkpoint-hmac-key"]=secrets.token_hex(32); json.dump(d,open(p,"w"),indent=2)'   # keeps the mock tokens
```

### 8.2 Connector secrets

Connectors read their credentials through the secrets provider (`<connector-id>/<name>`, for example `defender-endpoint/api-token`) on every call. Results, logs and errors are redacted with every value the provider handed out (NFR-08).

1. Create the new credential in the product (Defender app secret, FortiGate API key, CyberArk application user, ...). Keep the old one valid.
2. Replace the value under the same reference, without a restart. Vault or OpenBao: a new version of the connector's KV secret (`vault kv patch secret/knots/<connector-id> <name>=-`, value on stdin; OpenBao's CLI is `bao`, with the same arguments); Azure Key Vault: a new version of the secret `<connector-id>--<name>`. The worker picks it up within the cache's maximum age (`VIBESOAR_SECRETS_CACHE_SECONDS`, default 60 s, section 8.4). The development provider re-reads its file on each lookup; write the file atomically (temporary file in the same directory, then rename), keeping mode 0600.
3. Watch the connector's status (`listConnectors`) or the worker log for `ConnectorUnavailableError` and `PermanentConnectorError`. The circuit breaker opens after 5 consecutive failures and tries again after 30 s.
4. Revoke the old credential in the product only after the cache's maximum age has passed since step 2.

The external providers are in section 8.4. Mock connectors use the provider only when built with one; the demo needs no real secrets.

### 8.3 Keycloak

- **Realm signing keys.** In the admin console (Realm settings, Keys, Providers), add a new `rsa-generated` provider with a higher priority. Keycloak signs new tokens with it and still publishes the old public key. The API fetches the JWKS again when a signature does not verify, so it needs no restart. After the longest token lifetime (access tokens 5 min, ID tokens only used during login), disable and then delete the old provider.
- **Client secret.** The demo client is public with PKCE and has no secret. For a confidential client, regenerate the secret in Keycloak and update `VIBESOAR_OIDC_CLIENT_SECRET` in the same change. The API reads it at start, so restart it, which ends all sessions.
- **Bootstrap admin password** (`VIBESOAR_KEYCLOAK_ADMIN_PASSWORD`). It is only used when the Keycloak database is created. Change it in the admin console, and replace the bootstrap admin with a named, MFA-protected admin account.
- **User TOTP.** The demo seeds are public. In any shared environment, delete the seeded OTP credentials so that `CONFIGURE_TOTP` makes every user enrol again. The first login after enrolment is rejected with `mfa_required` on purpose (the enrolment was protected by the password only), and the user signs in again.
- **Restarting Keycloak** in `start-dev` mode loses its in-container database. The realm is imported again from `infra/keycloak/import/` on the next start. Production needs Keycloak with its own persistent database and must never import this file.

### 8.4 Secrets provider: Vault, OpenBao or Azure Key Vault (FT-060)

The worker's connectors read their credentials through one `SecretsProvider`, chosen by `VIBESOAR_SECRETS_PROVIDER` (`vibesoar_worker.secrets_provider`, `vibesoar_connector_sdk.secret_stores`). The default `file` is the development file of `VIBESOAR_DEV_SECRETS_FILE`, as before. An unknown value, or a chosen provider without its settings, stops the worker at start with the name of the missing setting; it never falls back to the file. Settings hold URLs and file paths, never a secret value.

**Where a reference lives.** A reference `<connector-id>/<name>` (for example `fortigate/api-token`) is:

- Vault or OpenBao: the key `<name>` of the KV v2 secret `<prefix>/<connector-id>` under the mount (`secret/knots/fortigate`, key `api-token`; HTTP `GET /v1/secret/data/knots/fortigate`). One KV secret per connector, so a policy grants one connector's path.
- Azure Key Vault: the secret `<connector-id>--<name>` (`fortigate--api-token`). Key Vault names allow letters, digits and `-` only, so a reference with `_` or `.` cannot be stored there.

| Setting | Default | Meaning |
|---|---|---|
| `VIBESOAR_SECRETS_PROVIDER` | `file` | `file`, `vault` or `azure-key-vault` |
| `VIBESOAR_SECRETS_CACHE_SECONDS` | `60` | Maximum age of a value in the worker's memory (0 to 900). A rotated or revoked value may be used this long |
| `VIBESOAR_SECRETS_TIMEOUT_SECONDS` | `5` | Per request to the provider (connect at most 3 s) |
| `VIBESOAR_SECRETS_CA_FILE` | system trust store | PEM bundle of the bank's CAs for the provider's TLS certificate |
| `VIBESOAR_SECRETS_PLAIN_HTTP_HOSTS` | `mock-world` | Compose service names reachable over plain `http` (demo only; everything else needs `https`, NFR-09) |
| `VIBESOAR_VAULT_ADDR` | none | `https://vault.bank.example:8200` |
| `VIBESOAR_VAULT_KV_MOUNT`, `VIBESOAR_VAULT_PATH_PREFIX` | `secret`, `knots` | The KV v2 mount and the path below it |
| `VIBESOAR_VAULT_NAMESPACE` | unset | Vault Enterprise or OpenBao namespace (`X-Vault-Namespace`) |
| `VIBESOAR_VAULT_APPROLE_MOUNT` | `approle` | The AppRole auth mount |
| `VIBESOAR_VAULT_ROLE_ID_FILE`, `VIBESOAR_VAULT_SECRET_ID_FILE` | none | The bootstrap credential, one value per file |
| `VIBESOAR_AZURE_KEY_VAULT_URL` | none | `https://<vault>.vault.azure.net` |
| `VIBESOAR_AZURE_TENANT_ID`, `VIBESOAR_AZURE_CLIENT_ID` | none | The worker's app registration |
| `VIBESOAR_AZURE_CLIENT_SECRET_FILE` | none | The bootstrap credential, one value in the file |
| `VIBESOAR_AZURE_AUTHORITY_URL` | `https://login.microsoftonline.com` | Entra ID authority (sovereign clouds have their own) |
| `VIBESOAR_AZURE_KEY_VAULT_API_VERSION` | `7.4` | Key Vault REST API version |

**Behaviour.** One provider per worker process: it logs in once, keeps its token and its cache, and registers every value it hands out, and every bootstrap credential and token, with the redactor that the runner and the action engine apply to results, errors and log fields (NFR-08). Vault tokens are renewed (`renew-self`) after two thirds of their lease; when renewal is refused (maximum TTL reached, token revoked) the provider logs in again. Entra tokens are fetched again five minutes before they expire, and once more when Key Vault answers `401`. No proxy from the environment, no redirects. Logs carry the provider, the step, the HTTP status and the duration, never a reference value, a token or a URL with a query.

#### The bootstrap credential

The worker needs one credential to reach the provider. It is read from a file on every login, so replacing the file needs no restart; mount it read-only, mode 0400, owned by the worker's user, never in the environment, never on a command line, never in the image.

- **Vault or OpenBao (AppRole).** One role per worker deployment, bound to the worker hosts, with a policy that reads only the connectors' paths:

  ```hcl
  # policy knots-worker
  path "secret/data/knots/*" { capabilities = ["read"] }
  ```

  ```sh
  vault write auth/approle/role/knots-worker token_policies=knots-worker \
    token_ttl=1h token_max_ttl=4h secret_id_ttl=720h \
    secret_id_bound_cidrs=<worker subnet> token_bound_cidrs=<worker subnet>
  vault read -field=role_id auth/approle/role/knots-worker/role-id   # into the role id file
  vault write -f -wrap-ttl=5m auth/approle/role/knots-worker/secret-id  # unwrap on the worker host
  ```

  The role id is not secret on its own, the secret id is; deliver the secret id response-wrapped through the bank's deployment tooling, so the person running the deployment never sees it. Nobody else gets the policy; operators who rotate connector secrets get `create` and `update` on the same path under their own identity.
- **Azure Key Vault.** One app registration for the worker, with the role **Key Vault Secrets User** on this vault only (or an access policy with `get` on secrets, nothing else). A client secret today; a certificate credential or workload identity federation is better and is pending.

**Rotating the bootstrap credential** (change ticket, four-eyes, as every rotation):

1. Vault: `vault write -f auth/approle/role/knots-worker/secret-id` (response-wrapped) gives a second, new secret id; the old one stays valid. Azure: add a second client secret to the app registration.
2. Replace the file on every worker host atomically (temporary file, then rename). The next login uses it; force one by restarting the worker, or wait for the token to expire (at most `token_max_ttl`, or the Entra token lifetime).
3. Check the worker log for `secrets provider logged in` (or `token issued`) and no `login refused`.
4. Revoke the old one: `vault write auth/approle/role/knots-worker/secret-id/destroy secret_id=-` (value on stdin), or delete the old client secret in Entra ID.

**Rotating a connector secret** is section 8.2: a new version under the same reference, picked up within `VIBESOAR_SECRETS_CACHE_SECONDS`; revoke the old credential in the product only after that time.

#### When the provider is down (NFR-12)

What degrades, and what does not:

- Values in the worker's cache keep working until their maximum age (default 60 s), so a short outage or a Vault leader election is not noticed.
- After that, every connector call that needs a credential fails with `SecretsProviderUnavailableError`, which the runner treats as a transient connector failure: actions stay in the durable queue and are retried with their idempotency keys, the context sections of the connectors concerned are degraded, and each connector's circuit breaker opens after 5 consecutive failures. A refusal (`SecretAccessDeniedError`: login refused, `403`) is a permanent error: it is not retried and needs a person (the grant, the policy or the bootstrap credential).
- Tickets, approvals, comments, the activity feed, the audit trail and sign-in keep working: none of them needs a connector secret. The mock world's own tokens (admin and scenario token, LR-6) and the audit checkpoint key are not read through this provider today.

Break-glass, in this order:

1. **Restore the provider** through its own procedure (Vault: unseal with the key holders, or fail over to the DR or performance replica; Azure: the vault's regional failover, or a restore of the soft-deleted vault).
2. **Act in the product consoles** (section 9). This needs no KNOTS credential at all and is the default.
3. **Only if KNOTS itself must act during a long outage**, and only with the CISO deputy's approval, written into the break-glass log: two people create an emergency file on the worker host (mode 0600, `{"<reference>": "<value>"}`) from the PAM's emergency copies of the connector credentials needed, start the worker with `VIBESOAR_SECRETS_PROVIDER=file` and `VIBESOAR_DEV_SECRETS_FILE=<that file>`, and log the start. When the provider is back: switch back, restart, shred the file, and rotate every credential that was in it (section 8.2).

#### Demo: OpenBao in compose (FT-060 step 2)

The tests use the mock world's Vault-API mock (`FakeVault`) and fake Key Vault (`FakeEntraTokenIssuer`, `FakeKeyVault`); `python -m vibesoar_connectors_mock.secret_stores.seed vault|key-vault` writes the development tokens into either over its own API. The running demo can use **OpenBao 2.7.2** (`quay.io/openbao/openbao`, MPL-2.0, pinned by digest, ADR 0026), opt-in, with the files in `infra/openbao/` (`infra/openbao/README.md`):

```sh
# in .env, or the env file of an isolated stack (e2e/stack/isolated.env.example): both lines
KNOTS_OPENBAO=full            # the services openbao and openbao-bootstrap join the profile "full"
KNOTS_SECRETS_PROVIDER=vault  # the worker's VIBESOAR_SECRETS_PROVIDER; default file
make demo-reset CONFIRM=yes   # or docker compose ... --profile full up -d
```

Without `KNOTS_OPENBAO` nothing changes: the services stay out of `--profile full` and the worker reads the dev file. `KNOTS_SECRETS_PROVIDER=vault` without OpenBao running leaves the worker without its AppRole files: every connector call fails as `SecretsProviderUnavailableError` (below), never silently on the file.

**Bootstrap.** On its first start (empty volume `openbao-data`):

1. `start.sh` (as root in the unmodified image) generates the static seal key into the volume `openbao-seal` and the bootstrap role's secret id into `openbao-seeder` (random, 0400, owner `openbao`, never printed), then the image's entrypoint starts `bao server` as the user `openbao`. On a later start both files must exist; a missing one stops the start rather than make a new key the storage cannot be unsealed with.
2. OpenBao unseals itself (`seal "static"`) and runs its one-time self-initialisation (`openbao.hcl`, `initialize`): KV v2 at `secret/`, AppRole, the policies `knots-worker` (read on `secret/data/knots/*`) and `knots-seeder`, and the roles `knots-worker` (tokens 1 h, at most 4 h) and `knots-seeder` (its secret id from the file of step 1). It does so with a root token that is revoked afterwards: no root token and no recovery key exist outside the server. The audit device writes every request to the container's log, values HMAC-ed.
3. The one-shot `openbao-bootstrap` (`openbao_bootstrap.py`, the backend image, on every `up`) logs in as `knots-seeder`, writes each `<connector id>/api-token` of the dev secrets file into `secret/knots/<connector id>` (a new version only where the value changed; the mock world's scenario token and the signing keys stay out), writes the worker's role id and secret id into the volume `openbao-approle` (0400, uid 10001; mounted read-only into the worker only), checks that those files read a seeded value and are refused a write, and revokes its tokens. Its log shows steps and counts only.
4. The worker starts after it (`depends_on`, `required: false` so the default stack does not need it), with `VIBESOAR_SECRETS_PROVIDER=vault`, `VIBESOAR_VAULT_ADDR=http://openbao:8200` and the two files.

The API keeps reading the dev file in the demo: its in-process mock connectors (`vibesoar_api.demo`) take their tokens there, and the mock world checks the same file, so both providers hand out the same values. A deployment that connects the API to real products moves the API to the same provider (follow-up: `VIBESOAR_SECRETS_PROVIDER` in `vibesoar_api.demo`).

**Rotation in the demo.** The dev file is the demo's source of truth (the mock world checks the tokens against it). To rotate a connector token: write the new value into the dev file (atomically, as in 8.2), then `docker compose ... --profile full run --rm openbao-bootstrap`. OpenBao gets a new version of that one connector's secret, and the worker picks it up within `VIBESOAR_SECRETS_CACHE_SECONDS` (60 s) without a restart; until then its calls with the old token are refused by the mock world and retried. The worker's own secret id: `KNOTS_OPENBAO_ROTATE_SECRET_ID=1` on that same run issues a new one, replaces the file and destroys the old one; the worker uses it at its next login (when its token reaches its maximum TTL, or after a restart).

**When OpenBao is down** (`docker compose ... stop openbao`): as above, values in the worker's cache keep working for up to 60 s; then every connector call fails with `SecretsProviderUnavailableError`, a transient failure: actions wait in the queue and are retried, the context sections of those connectors are degraded, each connector's circuit breaker opens after 5 failures. Tickets, the feed, approvals, sign-in and the audit trail keep working. `docker compose ... start openbao` brings it back: it unseals itself, the worker logs in again and the breakers close. Break glass in the demo is the provider `file` (`KNOTS_SECRETS_PROVIDER=file`, recreate the worker): the dev file holds the same values. A lost `openbao-seal` or `openbao-seeder` volume means a fresh OpenBao: `docker compose ... rm -sf openbao && docker volume rm <project>_openbao-data <project>_openbao-seal <project>_openbao-seeder`, then `up`. A change to `openbao.hcl`'s `initialize` blocks needs the same fresh start (self-initialisation runs once).

**Demo only, and what a bank does instead:**

| Demo | A bank |
|---|---|
| A static seal key in a volume on the same host | An HSM (`seal "pkcs11"`) or the bank's KMS (`seal "transit"`, a cloud KMS), or Shamir unseal keys held by named custodians |
| One node, integrated storage on a local volume | A three- or five-node raft cluster across failure domains, with snapshots (`bao operator raft snapshot save`) in the backup plan (section 7) and a DR replica |
| Plain HTTP on the compose network, no published port | TLS on the listener with the bank's CA (NFR-09); the worker trusts it with `VIBESOAR_SECRETS_CA_FILE`; network policy lets only the worker hosts reach it |
| Self-initialisation with a revoked root token, no recovery keys | An initialisation ceremony with recovery keys split among custodians, the root token revoked, administration through OIDC with MFA under named identities |
| The bootstrap role `knots-seeder` writes the development tokens and hands out the worker's secret id | No such role: operators write connector secrets under their own identity (8.2); the deployment tooling delivers the worker's secret id response-wrapped, bound to the worker's subnet (`secret_id_bound_cidrs`, `token_bound_cidrs`) with a `secret_id_ttl` |
| The audit device on the container's standard output | Audit devices to a file and to the SIEM (syslog or socket), two of them so one failing device does not block OpenBao |

## 9. Break-glass without KNOTS

KNOTS orchestrates, but it never replaces the products (EDR, firewalls, AD, Entra ID, mail security, NAC, PAM). Every action it offers can also be done in the product's own console. This procedure works when KNOTS, its database or Keycloak is down, and does not need any KNOTS component.

### Before an emergency (prepare once, test twice a year)

- A printed and an offline copy of this section, of the contact list (SOC lead, CISO deputy, network, IAM, PAM owners) and of the reporting deadlines (FINMA 24 h and 72 h after discovery, BACS 24 h, DORA 4 h after classification and at most 24 h after awareness; the YAML files in `packages/compliance/src/vibesoar_compliance/data/regimes/` are readable without KNOTS).
- Named emergency accounts in each product console (Defender, FortiGate or FortiManager, AD, Entra ID, CyberArk), vaulted in the PAM under dual control, separate from KNOTS' connector service accounts. KNOTS never holds these credentials.
- An offline break-glass log template (paper or a local, encrypted document): time (UTC), person, second person, product, target, action, reason, ticket or incident reference.

### During the emergency

1. **Declare break-glass.** Two people: the incident lead plus the CISO deputy or the SOC lead. Write the start time and reason into the log.
2. **Retrieve the emergency credentials** through the PAM's dual-control or sealed-envelope process. If the PAM is down too, follow the PAM owner's own emergency procedure.
3. **Act in the product consoles.** Four-eyes still applies: one person acts, the second watches and countersigns the log entry. Examples:
   - Isolate a device: Defender portal, device page, Isolate device.
   - Block an indicator: Defender indicators, or a block rule on the firewall manager.
   - Disable an account or reset a password: AD Users and Computers, and revoke sessions in Entra ID.
   - Purge mail: Defender for Office 365 Explorer, soft delete.
   - Narrow or disable a firewall rule: FortiGate or FortiManager policy, with the reason in the rule comment.
4. **Privileged sessions KNOTS opened earlier** expire on their own in the PAM. KNOTS requests every PIM activation and CyberArk check-out only for the session's duration (at most 4 hours). To end one sooner: Entra PIM, deactivate the assignment; CyberArk, terminate the PSM session and check the account in (the vault then rotates the password).
5. **Reporting clocks keep running.** The reporting officer works from the regime data and submits through the authority's channel as usual (KNOTS never submits anyway). Write the authority reference into the log.

### After KNOTS is back

1. Verify the audit chain (`uv run vs-audit verify`) and the database before reopening KNOTS to users.
2. Create or update the tickets for everything done during break-glass. Add the break-glass log as a markdown comment (the timeline) and mark each manual action with the product and the person.
3. Record reporting submissions with their authority references (`Mark as submitted`), so the clocks show them as met.
4. Re-read the products, so KNOTS shows the current state: firewall rulebase import (`POST /api/v1/firewall/rulebase/import`), the identity reconciler, and enrichment of the open incidents (its sweep picks them up).
5. Rotate every emergency credential that was used, through the PAM.
6. Internal audit compares the break-glass log with the products' own audit logs.

### Break-glass for the access rules (`vs-config activate`)

Use this when KNOTS runs but nobody can change its access rules through the life cycle (section 14), for example because a promoted RBAC version locked every platform admin out and nobody can sign in to roll back. It needs the host and the **database owner** login, never a KNOTS account.

1. Two people, as above: write the start time, the reason and both names into the break-glass log.
2. Choose the version to return to: one that was in PROD before (`uv run vs-config verify` lists the versions and the last activation; the evidence of each version is in the audit trail).
3. Make sure the audit checkpoint key is reachable (`VIBESOAR_AUDIT_CHECKPOINT_KEY_REF` in the secrets provider) and `VIBESOAR_AUDIT_CHECKPOINT_FILE` is set. Without the key nothing is activated.
4. Run, with the owner's database URL in `VIBESOAR_DATABASE_URL`:

   ```sh
   uv run vs-config activate --domain rbac --version <n> --reason "<ticket or incident reference>"
   ```

   It refuses a version that was never in PROD, the version PROD runs already, and a value that no longer hashes to its record or no longer passes today's guardrails (fail closed, G16). Otherwise it retires the version PROD runs, activates `<n>` (`config_activations`, kind `break_glass`), writes `config.break_glass` (actor `os:<login>`, with the reason), chains it into the audit trail at once and signs a checkpoint of the new head. Every process loads the version within one poll interval (5 s).
5. Exit codes: 0 activated (one JSON line with the versions, the activation id and the checkpoint), 1 refused (the reason code), 2 usage, key, file or database error (nothing changed).
6. Afterwards: the break-glass activation is the banner flag. It stays until a second platform admin promotes or rolls back through the life cycle, which re-establishes four-eyes. Internal audit reviews the `config.break_glass` record with the break-glass log. **Pending:** the banner for platform admins and auditors (CF-030) and an acknowledge route need a contract field (`ConfigDomain.breakGlass`).

## 10. Audit trail: verify and export to the SIEM

### Verify

```sh
uv run vs-audit verify                                  # exit 0 intact, 1 broken, 2 error
uv run vs-audit verify --anchor 1200:<hash held by the SIEM>
```

It walks the chain from `seq` 1 and checks every checkpoint in `VIBESOAR_AUDIT_CHECKPOINT_FILE`. Without checkpoints it warns that removed tail records cannot be detected. Auditors can also call `GET /api/v1/audit/verify` (chain only, no checkpoints). Schedule `vs-audit checkpoint` hourly and `vs-audit verify` daily, and alert on any exit code other than 0.

### Export

```sh
# JSON lines to a file (mode 0600). The SIEM forwarder picks it up.
uv run vs-audit export --format jsonl --target /var/log/vibesoar/audit-$(date -u +%F).jsonl --from-seq <next seq>
# RFC 5424 syslog over TLS (RFC 5425) straight to the collector
VIBESOAR_AUDIT_TLS_CA_FILE=/etc/pki/bank-ca.pem \
  uv run vs-audit export --format syslog --target tls://siem.example:6514 --from-seq <next seq>
```

- Targets: `-` (stdout), a file path, `udp://`, `tcp://` or `tls://host:port`. Plaintext `udp` and `tcp` are refused for anything but loopback unless `--insecure` is given. Use `tls://` (NFR-09).
- Every export writes its own audit record (`audit_log.exported`) before data leaves and ends with a signed checkpoint of its last record (unless `--no-checkpoint`). So the SIEM holds independent anchors for `verify --anchor`.
- Syslog uses facility 13 (log audit), severity informational for `success` and warning otherwise, structured data `[vibesoar@32473 seq=… actor=… action=… resource=… outcome=… sourceIp=… prevHash=… hash=…]`, and the JSON line as message.
- **Incremental export.** The CLI keeps no cursor. Take `<next seq>` as the highest `seq` the SIEM holds plus one, or from your own state file (the `seq` of the checkpoint line that ends the previous export, plus one). Overlaps are harmless: records are identified by `seq` and `hash`, so the SIEM can deduplicate.
- Auditors can export over HTTP with `GET /api/v1/audit/export?format=jsonl&fromSeq=…` (10 000 records or 8 MiB per page, next page in `X-Audit-Next-Seq`).

Tested on this commit: `append`, `checkpoint`, `verify` and `export --format jsonl` as an `audit_append` login. Syslog targets were not tested here (no collector).

**Known residual risk** (open finding, low): the payload filter is a denylist, so free-text keys such as titles can reach the 10-year log and the SIEM. A per-event allowlist would close it.

## 11. Manual checks: Lighthouse and OWASP ZAP

Neither tool is part of the offline toolchain or of `make check`. Run both before a release against the built app (section 4.2), and keep the reports in `reports/` (git-ignored).

### Lighthouse (accessibility at least 90, VS-030)

1. Run the API and `pnpm --filter @vibesoar/web preview` as in section 4.2, and sign in.
2. Chrome, DevTools, Lighthouse: categories Accessibility (plus Best practices), mode Navigation, run once for Desktop and once for Mobile, on `http://127.0.0.1:4173/queues/mine` and on a ticket page (`/tickets/SEC-INC-48213`).
3. Save each report as HTML into `reports/`. Anything below 90 blocks the release.

DevTools Lighthouse works offline. The automated stand-ins (`src/shell/a11y.test.tsx`, `src/styles/tokens.test.ts`) run with every `make test`.

### OWASP ZAP baseline (no high findings, VS-040)

The baseline scan is passive: it spiders and reports, and it does not attack. Mirror the image into the bank's registry for air-gapped use, and pin the approved version instead of `stable`.

```sh
mkdir -p reports && chmod a+w reports          # the ZAP container writes as its own user
# API, unauthenticated surface
docker run --rm --network host -v "$PWD/reports:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t http://127.0.0.1:8000/api/v1/me -r zap-api.html -J zap-api.json
# Built web app (section 4.2)
docker run --rm --network host -v "$PWD/reports:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t http://127.0.0.1:4173/ -r zap-web.html -J zap-web.json
```

For an authenticated scan, sign in in a browser, copy the value of the `__Host-vibesoar_session` cookie and let ZAP add it to every request:

```sh
  ... zap-baseline.py -t http://127.0.0.1:4173/queues/mine -r zap-web-auth.html \
  -z "-config replacer.full_list(0).description=session -config replacer.full_list(0).enabled=true \
      -config replacer.full_list(0).matchtype=REQ_HEADER -config replacer.full_list(0).matchstr=Cookie \
      -config replacer.full_list(0).regex=false \
      -config replacer.full_list(0).replacement=__Host-vibesoar_session=<value>"
```

Sign out afterwards, so the session ends. Exit codes: 0 no warnings, 1 at least one FAIL, 2 warnings only. Review every warning, and record accepted ones with a reason in the threat model ([threat-model.md](threat-model.md), VS-040). A high finding blocks the release.

Not run in this environment (no ZAP image available offline). The CI job `dast:zap` runs it; its first pipeline run is the evidence.

## 12. Flows: authoring and the demo repository

Flows were the Jupyter notebooks of the data flow ([ADR 0011](adr/0011-jupyter-notebook-flows-for-the-data-flow.md)). **Since NB-060 they are notebooks of their capability** (section 18, [capabilities/README.md](../capabilities/README.md)): the normalise flows are the Silver notebooks, the decision flows the Decide notebooks, the CMDB flow `ticketing/enrich-service-context`. Each keeps its flow's id and history, so its versions, scenarios, shadow runs and canaries go on as before. The legacy folder `flows/` holds only the legacy flow tests and the proofs that each notebook equals its flow, until NB-090. Platform admins write notebooks; another platform admin promotes them to PROD. In the product a notebook is changed in the notebook editor (ADR 0022: the notebook page → **Edit in the editor**); the container below is for trying one out on a laptop.

### Authoring container (`make notebooks`)

```sh
make notebooks          # prints the JupyterLab URL with a fresh token
make notebooks-down     # stops it; the token ends with the container
```

- **Local only.** JupyterLab listens on `127.0.0.1` (`NOTEBOOKS_PORT`, default 8888) with a fresh random token per start, and refuses to start without one. It is not a compose service and not part of the profile `full`; the product ships no Jupyter server.
- **What it sees.** `capabilities/` (read-write, so edits land in your checkout), `template/` (the template capability folder `detection/` with its Silver notebook, read only) and `samples/` (read only): the synthetic batch of every source, exactly as the TEST pipeline gives it, generated from seeds by `infra/notebooks/samples.py` into `~/.cache/knots/notebook-samples/` (`NOTEBOOKS_SAMPLES`; outside the repository, so no linter picks them up). No `.env`, no secrets, no database, no git history. It runs as your user, with a read-only root file system, no capabilities, 2 GB and 512 processes ([infra/notebooks/README.md](../infra/notebooks/README.md)).
- **Offline.** The image installs only from the wheelhouse `vendor/notebook-wheels` (hashes from `infra/notebooks/requirements.txt`, the same versions as `uv.lock`) and is built with `--network=none`. `make notebooks` fills the wheelhouse once from the package index; afterwards it needs no network. For an air-gapped machine copy `vendor/notebook-wheels/` and the base image (`docker save python:3.13.18-slim-trixie`, then `docker load`) along with the bundle of section 3. The container itself still has the default Docker network; it holds synthetic data only.
- **Testing.** On the host, `make notebook-test NAME=<capability>/<stem>` runs one notebook's test with coverage **in the sandbox** (Landlock ABI 6+ and seccomp, Linux x86-64), like the sync and CI; `make notebooks-test` runs every notebook's test, replays, TEST pipeline and scenarios. Only the sandboxed result at the sync counts for promotion.
- Notebooks are saved without outputs and checkpoints stay in the container, so no sample record reaches git. Commit on the host with `git -c user.email=<login>@privatbank.example commit`: only commits by an existing platform admin's address are registered.

### Demo repository (`make demo-capabilities`)

```sh
make demo-capabilities                      # also the reset's step capabilities (make demo-flows and demo-connectors are aliases)
make demo-capabilities PROD=yes             # the reset's finish: Silver record and Gold notebooks to PROD, the switches to gold
make demo-capabilities CHANGES=yes          # after the reset: NB-051's two version 2 notebooks through their gates
make demo-capabilities FLOWS_DEMO_REPO=...  # another location
```

- Builds the git repository the demo reads its content from, `var/flows-repo/` (git-ignored through `var/.gitignore`): one commit of `capabilities/` as it ships, by `admin1 <admin1@privatbank.example>`, at a fixed date, so the same files give the same commit SHA on every run. It replaces only a repository it or `demo_flows.py` created itself. The access rules demo (section 14) commits `config/rbac/` on top.
- Then, through the service layer of the API with the seeded users as principals (`scripts/demo_capabilities.py`; HTTP would need an OIDC session with MFA): the baseline activations, the sync by admin1, the worker's test runs in the sandbox, admin1 deploys to TEST with a justification, the TEST pipeline and the scenarios, admin2 promotes to PROD through the gate, admin1 enables. The policy and the database check every step as for a request; each is audited as the user it names. Section 18, "The content repository and the demo reset", lists what each form does.
- Local databases only (`127.0.0.1`, `localhost`, carrying the demo marker); idempotent on a database it already set up. It needs the sandbox; without Landlock the versions stay `draft` and the script says so (exit 1, `make demo-reset` continues).
- **The API and the worker must read the same repository**, or deploy and promote answer `409 hash_mismatch` or `repository_unavailable`:
  - `make dev`: `VIBESOAR_FLOWS_REPOSITORY=var/flows-repo` in `.env`.
  - Containers: both read the content repository volume `content-repo` (`/var/lib/knots/content.git`); the script fetches every commit it makes into it (`DEMO_CONTENT_PUSH`, section 18). A commit made by hand in `var/flows-repo` needs the same fetch.

### Automations and flow signals

A signal a PROD flow produced may start only a **low-risk** playbook listed in `VIBESOAR_AUTOMATIONS_FLOW_ORIGIN_PLAYBOOKS` (worker, default empty; review M4). The seeded rules start high-risk playbooks (phishing purge, credential stealer response, IOC block), so the list stays empty in the demo: listing `phishing-purge` would change nothing, because the risk check comes first. With the `report-phishing` and `defender-xdr` flows enabled, their new signals therefore skip the seeded rules with `flow_origin_not_allowed`, by design; the rules still fire on work item events and on signals of sources without an enabled flow. The seeded rules carry explicit input bindings (sender to domain, messages to mail, device, user and C2 address, IP addresses and domain), so a rule that fires starts its playbook instead of skipping with `inputs_missing`.

## 13. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `make db-up` fails with `set it in .env` | `.env` is missing. Run `make setup` or `cp .env.example .env` |
| Keycloak still has an old realm | The import is skipped if the realm exists. Delete the realm in the admin console or recreate the container (`make db-down && make db-up`) |
| Login ends with `401 mfa_required` | The ID token has no `otp` in `amr`. Sign in with the one-time code; after a new TOTP enrolment, sign in once more |
| The code is rejected | The clock is off (TOTP has 30 s steps) or the realm's brute-force protection locked the user for a while. Check `date -u`, wait, or unlock the user in the admin console |
| Pages show data that does not change | The web dev server runs with MSW mocks. Restart with `VITE_API_MOCKS=false` |
| Every page shows an error | No session. Sign in through `/api/v1/auth/login` (section 4.4) |
| Context sections stay `unavailable` | The worker has no mock tokens: run `make dev-secrets` (or `make docker-up`, whose `dev-secrets` service fills them) and restart the worker. A section that says "No device on this ticket" is correct for that ticket. Resolved tickets are not enriched again by the sweep |
| Connect answers `409 pam_unavailable` | No PAM, PIM or EDR connector in the API process: the mock tokens are missing (`make dev-secrets`), then restart the API |
| Worker `/readyz` is 503 | Run `uv run vs-db migrate` |
| `vs-audit` exit 2 `permission denied to set role "audit_append"` | The login is not a member of `audit_append`. Use the audit login (section 6) |
| `vs-audit verify` fails after a restore | Expected. Follow section 7, "Audit checkpoints after a restore" |
| `vs-audit verify` says `signature invalid` | Wrong key for this checkpoint file, for example after a rotation (section 8.1). Real tampering is only ruled out with the right key |
| Port 4173 in use | The web container and `vite preview` both use it. Stop one of them |
| Deploy or promote of a flow answers `409 hash_mismatch` or `repository_unavailable` | The API reads another flow repository than the one the versions came from. Point `VIBESOAR_FLOWS_REPOSITORY` of the API and the worker at the demo repository (section 12) |
| `make notebooks` fails with `pull access denied` or a missing base image | The image is built without network. `docker pull python:3.13.18-slim-trixie` once (or `docker load` it) |
| `make homelab-build` stops with `readable-context: ... not readable by every user`, or a notebook answers 409 `content_unreadable` | Git ran under `umask 077`, so tracked files are 0600. Never run git (checkout, pull) or a build under umask 077 on a host; the build check (`scripts/homelab/readable_context.py`) refuses it. Fix: `git ls-files -z \| xargs -0 chmod go+r` and `chmod go+rx` on the folders it names, then rebuild under umask 022 (AN-087) |
| Two worktrees fight over the same containers | The compose project name is fixed (`knots`), so every checkout shares one PostgreSQL and one Keycloak. Tests use throwaway databases. Use a separate database for manual experiments |

## 13. KNOTS surfaces: operator checks (KN-033)

What the security review of the KNOTS surfaces ([threat model](threat-model.md), section 10)
expects from the operator.

| Check | How | Why |
|---|---|---|
| The worker host can sandbox flows | Linux x86-64, `landlock` in `/sys/kernel/security/lsm`, and `uv run python -c "from knots.sandbox import landlock_abi; print(landlock_abi())"` prints 6 or more on the worker host (inside the container). Docker 24 or later with its default seccomp profile | Run mode needs Landlock ABI 6. On an older kernel the sandbox refuses to start (fail closed): an enabled PROD flow then rejects its batches as `normaliser_error`, visible on the sources dashboard. Disable the flow (the built-in normaliser takes over) until the kernel is upgraded (KT-X3) |
| The flow repository is admin-owned | `VIBESOAR_FLOWS_REPOSITORY` points at a path only platform admins write; compose mounts it read only (`/flows-repo`) | The local git mock trusts the author that git records (KT-N7, demo only). Before production: GitLab with verified pushers or signed commits |
| Flow signals start no response action | Keep `VIBESOAR_AUTOMATIONS_FLOW_ORIGIN_PLAYBOOKS` empty unless a low-risk playbook was approved for it | Admin-written code must not trigger actions on its own (KT-U3) |
| Alerts on the pipeline metrics | Page the SOC on `vibesoar_signals_escalation_overflow_total` (a source used up its hourly incident budget, KT-G5) and on `vibesoar_signals_rejected_total{reason="normaliser_error"}` (a flow fails); watch `knots_portal_refusals_total` for probing of the portal catalogs (KT-P1) | The escalation budget keeps one source from burying the SOC; the overflow waits in triage |
| Alerts on the canaries and the flow gate (LR-1 to LR-15) | Page on any increase of `vibesoar_signals_canary_impersonation_total` (a signal claimed to be a canary without a registered canary run) and on `vibesoar_canary_integrity_violations{kind} > 0`; page on `vibesoar_signals_source_held_seconds > 300` (a source's batch is held, LR-7); watch `vibesoar_signals_batch_retries_total`, `vibesoar_signals_quarantined_total` and `vibesoar_flows_shadow_dropped_total{reason}` | A forged canary could hide a real incident as a test item; a held batch means signals of that source are not being processed |
| One API process | Run a single API process until sessions and rate limits use a shared store | Both are in memory per process (KT-X1, F-INMEM) |
| The directory cache follows the IdP | Keep `users` (roles, `active`, `manager_id`) in step with the IdP and HR: in the demo the seed fills it, in production the directory import. Complete leavers through KNOTS, which sets `active = false` | Contributor roles, the automation enabler re-check and approval routing read the cache, not the IdP (KT-X2) |

## 14. Configuration: versioned access rules

The access rules (RBAC) are versioned content ([ADR 0017](adr/0017-configuration-as-versioned-content-rbac-first.md), [API module](../apps/api/src/vibesoar_api/config/README.md)): documents in the flows repository under `config/rbac/`, compiled into the rule tables the API and the worker decide with. The rules of the pipeline itself (who syncs, deploys, approves and promotes) are code (G17).

### Settings

| Setting | Default | What |
|---|---|---|
| `VIBESOAR_FLOWS_REPOSITORY`, `VIBESOAR_FLOWS_BRANCH`, `VIBESOAR_FLOWS_AUTHOR_DOMAINS` | as for flows | Where the content lives and whose commits count (C10). Commits of an author who maps to no KNOTS user are not registered, and a later version that contains one is `invalid` (`unmapped_author`) |
| `VIBESOAR_CONFIG_OWNER_GROUP` | `ciso-office` | The owner team: an `approver` in this IdP group approves every change that widens (C1) |
| `VIBESOAR_CONFIG_SHADOW_MIN_HOURS`, `VIBESOAR_CONFIG_SHADOW_MIN_DECISIONS` | 24, 1000 | The shadow evaluation a promotion needs (C6); an emergency narrowing skips it |
| `VIBESOAR_CONFIG_BASELINE_ON_START` | `false` (`true` in the compose stacks) | The first start without any activation activates the shipped baseline as version 1 (`config.baseline_activated`); for `make dev`, add it to your own `.env` (never to `.env.example`: worktrees copy it, and their tests must not write the baseline) |
| `VIBESOAR_CONFIG_SYNC_PER_MINUTE`, `..._MUTATIONS_PER_MINUTE`, `..._TEST_RUNS_PER_MINUTE` | 6, 30, 6 | Rate limits per person |

### A change, step by step

1. A platform admin commits the change to `config/rbac/` (with `<login>@privatbank.example` as the author) and syncs: `POST /api/v1/config/rbac/sync`. Each new commit becomes a version and is validated at once: schema, compile, the guardrail sweep, the access suite (`config/rbac/tests/*.yaml`). Removing a case of the PROD suite makes the version `invalid` (`access_case_removed`).
2. A platform admin (the author too) deploys it to TEST with a justification (C7: plain text, 20 to 2000 characters; put the bank's change reference in it, KNOTS reads no work item). From here on every step is one audit record carrying it, and no activity entry. Deploy starts the shadow evaluation and computes the impact report.
3. If anybody gains, an `approver` of the owner team who gains nothing approves it (`approve-owner`), bound to the compiled hash and the impact report they saw.
4. **Another** platform admin promotes it (not the author, a contributor since PROD, the deployer or a gainer) after at least 24 h and 1000 shadow decisions, confirming the commit, the hashes, the reviewed evaluations and `restorePrevious`, and giving their own justification. The previous version is retired; `config_activations` records the switch.
5. A platform admin or SOC lead marks a bad PROD version degraded (with a reason); any platform admin then rolls back to the immediately previous version in one click, if that version passes today's guardrails and the pinned cases and its replacement did not record `restorePrevious: blocked`. Anything else is a new commit through the whole life cycle.

### Before a release (`vs-config check`)

```sh
uv run vs-config check     # the version PROD runs against the new code; also recompiles it from git
uv run vs-config verify    # compiled hashes, the activation chain, one version in PROD
```

Run both with the new release's code before the deploy. `check` fails (exit 1) when the PROD version no longer loads, no longer passes today's guardrails or no longer compiles to the same hash from its commit: fix the content first, through the life cycle, instead of failing at start.

**Pending:** the per-process loader, `/readyz` (`config_unavailable`) and the shadow counts are CF-021; the read count changes of the impact report and the simulation are CF-022; the evidence bundle and point in time are CF-024.

### Every domain, and a version that cannot load (FT-093)

The same life cycle runs for `rbac`, `sla`, `compliance`, `connectors`, `detection`, `response`, `privacy` and `insider` (`config/<domain>/` in the flows repository; the overview **Platform › Access configuration** has one card per domain, each with its own "Sync from the repository"). Every process loads the version PROD runs and checks it first (hash, guardrails, suite). When a process cannot load it (`config.load_refused`, the version becomes `degraded`), nothing falls back to the sources of before or to the shipped baseline (G16). What stops depends on the domain ([ADR 0017, amendment of 2026-11-14](adr/0017-configuration-as-versioned-content-rbac-first.md), NFR-12):

| Domain that cannot load | What answers 503 | `details.reason` | `/readyz` |
|---|---|---|---|
| `rbac`, `connectors`, `detection`, `response` | every request but `/healthz` and `/readyz` | `config_unavailable` | 503 `checks.config: config_unavailable` |
| `sla` | creating a work item (every route and module that does), a change of priority, the SLA policy list | `sla_config_unavailable` | 200 `status: degraded`, `checks.configDegraded: sla` |
| `compliance` | every compliance and reporting route (regimes, frameworks, deadlines, a work item's obligations and their clocks, assessments, drafts, submissions) | `compliance_config_unavailable` | 200 `status: degraded`, `checks.configDegraded: compliance` |
| `privacy` | every breach route (opening a breach, the assessment, the sign-off, drafts, notices, the register and its export; AN-013) | `privacy_config_unavailable` | 200 `status: degraded`, `checks.configDegraded: privacy` |
| `insider` | every mutating insider case route (opening, a reveal and its decision, an extension and its decision, a collection request and its decision, a referral, a closure; AN-022) and the release of a legal hold over an insider case (AN-024); reads of existing cases keep working | `insider_config_unavailable` | 200 `status: degraded`, `checks.configDegraded: insider` |

Every other route keeps working, and running SLA clocks keep their due times (they are stored with the work item). A degraded `/readyz` keeps the process in the load balancer; alert on `status: degraded` and on `config.load_refused` in the SIEM export. What to do:

1. Find the refusal: `uv run vs-config verify`, and the `config.load_refused` record (refusal code, check, failed case ids).
2. If the version PROD runs is at fault, any platform admin rolls back to the version before (section 14, step 5; `degraded` is set by the refusing process, so the rollback is offered at once). The rollback is refused when that version no longer passes today's guardrails or the pinned cases, or when it and the paired domain's PROD version break the reporting clock (below).
3. If no platform admin can act, break-glass with the domain: `uv run vs-config activate --domain sla --version <n> --reason "<reference>"` (section 9).
4. If the code is at fault (a release that no longer loads a valid version), roll the release back; `vs-config check` before the next deploy (above).

### SLA policies: the migration path

Before FT-040 the `sla_policies` table decided the clocks of a new work item. On the first start the shipped SLA baseline becomes version 1 only when the table's valid rows decide exactly what it decides; otherwise the domain is **held** (`config baseline held`, `legacy_values_differ`) and the table keeps deciding. To move an installation's own rows into the life cycle:

```sh
uv run vs-config sla-export --out /tmp/sla            # the rows as config/sla documents
# review, then commit them to config/sla/ of the flows repository (assignments, policies, vulnerability)
uv run vs-config adopt --domain sla --commit <sha> --reason "<change reference>"
```

`adopt` (host, database owner login) refuses documents that decide anything else than the rows (`differs_from_legacy`), a domain that is not held (`not_held`) or already has a version (`already_activated`), and documents that break a guardrail or the reporting clock in force (`guardrails_failed`, `sla_exceeds_reporting_clock`). It activates the commit as version 1 (`config.baseline_activated` with `adoptedFrom: sla_policies`); every later change goes through the life cycle. **Going back:** to an earlier version with the rollback or break-glass (an adopted version 1 returns to PROD like any activated one, migration 0045); never to the table: once a version was activated, the table decides nothing a new work item gets.

### Compliance: the migration path

Before FT-050 the data directory decided the reporting regimes and control frameworks (`VIBESOAR_COMPLIANCE_DATA_DIR`, else the shipped data). An installation whose directory decides anything else than the shipped data holds the domain the same way (`legacy_values_differ`) and keeps its directory deciding until it adopts it:

```sh
uv run vs-config compliance-export --out /tmp/compliance   # regime-<id>.yaml, framework-<id>.yaml, byte for byte
# review with compliance, then commit them to config/compliance/ of the flows repository
uv run vs-config adopt --domain compliance --commit <sha> --reason "<change reference>"
```

The same refusals apply (`differs_from_legacy`; `legacy_unreadable` for a directory that never loaded, whose installation answered 500 for compliance until it was fixed). The adoption is `config.baseline_activated` with `adoptedFrom: compliance_data_dir`. Every later change needs the compliance owner's approval (every change, in either direction). **Going back:** rollback or break-glass to an earlier version; a reporting clock that started under an earlier version keeps the earlier of its due times. Once a version was activated, the directory is no longer read: keep it unchanged until the adoption, and archive it afterwards.

### SLA and reporting clocks: the pair is checked at every activation

SLA3 holds every SLA version to the 24 h of the earliest initial report (FINMA, ISG, DORA). A compliance version may shorten a reporting clock, so the pair is checked whenever either domain is activated (promotion, rollback, adoption, break-glass): the SLA's `analyst-review` of a critical or high incident is never longer than the shortest offset from `discovered` of a regime that applies to incidents. The domain activated second is refused with 409 `sla_exceeds_reporting_clock` (`details.slaPaths`, `details.compliancePaths`). To shorten a reporting clock below today's assessment target, **promote the faster SLA version first**, then the compliance version; to give the assessment more time, lengthen the reporting clock first (with compliance's approval). The promotion gate page does not show this check yet; the promotion's answer does.

### Upgrade step: the data-subject clocks as data (AN-051)

From AN-051 on, which reporting clocks a breach notice meets is regime data, not code: a deadline rule with `satisfiedByNotice: true` (only a `target` rule of a regime for `data_breach`, guardrail CMP9). The code list of before (`fadp-art24` `subjects`, `gdpr-art34` `communication`) is gone. A `compliance` version in PROD keeps the content it was approved as: the upgrade loads it unchanged (its stored value and its commit hash the same; the flag, absent, reads as `false`), and nothing edits it.

**After upgrading to this release, promote a `compliance` version with the flag on the data-subject rules:** the demo's version 3 (`config/compliance/demo-v3/`, committed on top of demo version 2; the demo reset does it), or an equivalent version of the bank's own with `satisfiedByNotice: true` on its data-subject rules. Through the life cycle: sync, deploy to TEST as a platform admin with the justification, the owner's approval bound to the hashes, promotion by another person; `compliance` has no shadow window. **Until then a sent notice does not meet the data-subject clocks, a documented dispensation does not either, and such a breach cannot close** (`409 deadline_open` naming the clock); an approved notice is no draft for a submission to that clock (`409 draft_not_approved`). Nothing becomes less strict: the clock can still be met by a submission with an approved draft. **Breaches already running stay strict:** for a clock that started under an earlier version, both versions must mark the rule (the stricter of the two, as for a rule's `kind`). A breach whose obligations started while a version without the flag was in PROD therefore keeps needing a submission for its data-subject clock (an approved draft for that rule, then the submission recorded) even after the new version is promoted; only breaches opened after the promotion close with their notice or dispensation. List the open breaches before the upgrade and tell their DPO teams.

The same release requires the **reasons for the delay for every late statutory submission** (FINMA, ISG, DORA too, not only GDPR Art. 33): a report recorded after its legal due time is refused with `422 delay_reason_required` until a reason is given. Tell the reporting officers before the upgrade.

### The impact report of a `response` version

Besides the structural diff of the values, the report replays the playbook runs of the last 30 days (at most 20 000 action steps) with PROD's and the candidate's values: per playbook and step, how many runs a configured gate would stop (`.gate`), how many would exceed a configured blast radius (`.limit`), how many could not start (`.refused`) and how many would render other values (`.params`). Counts only. `excludedServiceTiers` is not replayed (its change is in the structural diff).

### Personal-data breach handling: the `privacy` domain (AN-012)

`config/privacy/breach.yaml` holds the controllers and their DPO teams, the vocabularies of a breach assessment, the bank's risk matrix and its floors, the data-subject notice templates and the retention ([`config/privacy/README.md`](../config/privacy/README.md), ADR 0028 PD6). Decision support, not legal advice: the shipped document is a demo example (`validated: false`), which the bank's DPO and Legal check before production use.

- **Owner:** the configuration's owner team, `VIBESOAR_CONFIG_OWNER_GROUP` (`ciso-office`, role `approver`); no setting of its own (ADR 0028 Q6, decided by the user). Every change needs its approval, a higher floor as much as a lower one. **The DPO has no veto on the method:** ADR 0017's gate takes one owner approval, so an `approver` of `dpo-ch` or `dpo-eu` is refused as owner (`no_rule`) unless they are also in the owner team. Ask the DPO to review a change before the owner approves it; that review is outside KNOTS.
- **Version 1** is the shipped baseline and activates on the first start like `detection` and `response`: nothing decided before the domain, so nothing holds it. `vs-config adopt --domain privacy` does not exist (`not_adoptable`): an installation replaces the demo controllers (`example-privatbank-ag`, `eu-subsidiary`) and templates with its own as **version 2**, through the whole life cycle with the owner's approval and four-eyes promotion. Until it does, the demo controllers name the DPO teams `dpo-ch` and `dpo-eu`, and nobody works a breach anyway until an `rbac` version names `data_breach` (deny by default).
- **Guardrails PRV1 to PRV6** hold whatever the owner approves: every controller with a DPO team and a Swiss or EU jurisdiction, a complete matrix, floors that only raise, four sections per template, at least two years of retention, and the kept categories `client_identifying`, `special_category`, `criminal_proceedings` and `credentials` with their marks. A refusal names the path and the reason code.
- **Controllers and `rbac` go together.** The breach steps of the active `rbac` version (`breaches.<controller>.*`) must name each controller's DPO team. When they do not, every breach decision answers `breach_steps_mismatch` (fail closed). To add or move a controller, promote the `rbac` version with its steps and bound group first, then the `privacy` version.
- **A version that cannot load** stops only the breach routes (503 `privacy_config_unavailable`, table above). Roll back or break-glass as for every domain: `uv run vs-config activate --domain privacy --version <n> --reason "<reference>"`. Until a version is loaded, the breach routes answer the same 503: there is no source of before to fall back to (G16).

### Insider risk case guardrails: the `insider` domain (AN-021)

`config/insider/guardrails.yaml` holds the trigger kinds a case may open from, the legal entities whose employees a case may be about, the review period with Legal's extensions and the longest case, the collection window, the retention per outcome, the reveal's duration and named readers, and the DPIA and employee notice references ([`config/insider/README.md`](../config/insider/README.md), ADR 0029 IR8). Decision support, not legal advice: the shipped document is a demo example (`validated: false`), which the bank's DPO and Legal, and under SECO's guidance the employee representatives, check before production use.

- **Owner:** the DPO team, `VIBESOAR_CONFIG_INSIDER_OWNER_GROUP` (default `dpo-ch`, role `approver`; ADR 0029 Q4, decided by the user). It is independent of `insider-risk`, which investigates, and of the CISO office, which directs it; owning the domain gives it no read of any case. An `approver` of `insider-risk`, `legal` or `ciso-office` is refused as owner (`no_rule`). The DPO team reads the versions, diffs and impact reports of this domain only. **A widening needs its approval** (a trigger kind enabled, a legal entity added, a longer period, a longer reveal, more readers, a new reference, country, rules or warning); **a narrowing only the two platform admins**. Set the variable in the API's environment; it is never content (G17).
- **Version 1** is the shipped baseline and activates on the first start: nothing decided before the domain, so nothing holds it. `vs-config adopt --domain insider` does not exist (`not_adoptable`): an installation's own values arrive as **version 2**, through the whole life cycle with the DPO team's approval. Replace the demo references (`DPIA-2026-007 (demo)`, `MON-REG-2026-02 (demo)`) with the bank's own DPIA and monitoring regulation before production use.
- **The EU subsidiary.** Version 1 covers `eu-subsidiary` (`LU`) under the Swiss rules by the user's decision (ADR 0029 Q5). **A production use for an EU subsidiary needs that country's check first** (GDPR Art. 88 national rules; in Germany, for example, a works agreement under §87(1) Nr. 6 BetrVG). The Luxembourg rules are not verified. Until that check, a bank removes the entry (a narrowing) or keeps the warning in its `notes`, which IRG8 requires.
- **Floors and ceilings in code** hold whatever the owner approves: never a UEBA trigger (IRG1, `trigger_ueba_not_allowed`, enabled or not), a country code for every legal entity (IRG8), review period at most 90 days, an extension at most the review period, a case at most 365 days, collection at most 365 days back, retention at most 90 days after `no_finding` and 10 years after `referred_hr`, a reveal at most 30 days and 4 named readers, both references set. A refusal names the path and the reason code.
- **A version that cannot load** stops only the insider routes in the table above (503 `insider_config_unavailable`). Reads of existing cases keep working, and the retention sweep (`vibesoar.insider.retention`, AN-022) **waits**: it deletes nothing on an unknown configuration. Roll back or break-glass as for every domain: `uv run vs-config activate --domain insider --version <n> --reason "<reference>"`. Until a version is loaded the same routes answer 503: there is no source of before.
- **The worker** refuses only the jobs that need the domain (AN-049): with `insider` unavailable the retention sweep is refused and retried by the queue, every other job runs, and the worker's `/readyz` names the domain.

### Before production: KNOTS Simple UEBA and insider cases abroad (AN-090)

> **Warning: KNOTS Simple UEBA must be cleared with Legal, the DPO and the employee representatives before production** (ADR 0029 Q7, threat model AN-T3). It scores every user every hour, with an HR factor for the notice period. The legal check of 2026-11-16 (ADR 0029, Context; research, not legal advice) found that **no clause in the employment contract can make behaviour monitoring lawful** (SECO's guidance on Art. 26 ArGV 3 names AI-based automated analyses of employee data; Art. 362 OR makes Art. 328b OR relatively mandatory; for the FDPIC consent is no sufficient justification). It is defensible for security reasons only when **all** of these hold: a security-only purpose; pseudonymised by default and revealed only on a trigger; a monitoring regulation, with the employees informed and consulted (Art. 19 nDSG, Art. 5 and 6 ArGV 3); a person decides (Art. 21 nDSG); a DPIA (Art. 22 nDSG); need-to-know access; a short, fixed retention. Open for the bank's Legal: whether the score is high-risk profiling (Art. 5 lit. g nDSG, and then Art. 31 nDSG as the basis), the retention periods, and how the employees are involved. KNOTS guarantees only that a score never opens an insider case and is never its trigger (IRG1) and that the HR factor is need-to-know. Until the bank has decided, keep KNOTS Simple UEBA to the demo and its fictional people.

> **Warning: insider cases for an EU subsidiary need that country's check first** (ADR 0029 Q5, threat model AN-T4). The demo covers `eu-subsidiary` (`LU`) under the Swiss rules. The national rules under GDPR Art. 88 (in Germany, for example, a works agreement under §87(1) Nr. 6 BetrVG) are not verified. Before production, Legal checks the country's rules, or the bank removes the entity from `config/insider/guardrails.yaml` (a narrowing; see "The EU subsidiary" above).

## 15. Connectors as content

How KNOTS calls a product is versioned content ([ADR 0018](adr/0018-connectors-and-actions-as-versioned-content.md)): one definition per product, shipped in `connectors/<id>/` (named requests, mappings, actions, optional sandboxed scripts, fixtures and scenarios), with the life cycle of flows and configuration (TEST, shadow, four-eyes, owner approval for action changes, canaries, bounded rollback, evidence).

**Since NB-060 the products are read and acted on through the Bronze and Act notebooks of `capabilities/`** (section 18). The connector definitions stay for two things until NB-090: KNOTS activates the shipped ones as version 1 at the first start, and they give `health` and `describe`, which the broker sends directly (ND7); and they are what `VIBESOAR_CONNECTOR_SOURCE=content`, the rollback for one release, reads. The egress, least-privilege and stop rules below hold for both. Credentials, the base URL and the tenant are **instance configuration, never content**. The modules: [`vibesoar_api.connector_content`](../apps/api/src/vibesoar_api/connector_content/README.md) (routes, gate, `vs-connectors`), [`vibesoar_worker.connectors`](../apps/worker/src/vibesoar_worker/connectors/README.md) (loader, scripts, shadow, checks), [the broker](../packages/connector-sdk/src/vibesoar_connector_sdk/broker/README.md). The threats and their tests: [threat model section 15](threat-model.md).

### Egress: the allowlist and a firewall per worker

| Setting | Where | What |
|---|---|---|
| `VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST` | API, worker | **Required in production** (the processes refuse to call any content connector without it). Comma-separated host names (`edr.bank.example`), suffixes with at least two labels (`.bank.example`) and CIDRs. Every instance's base URL and OAuth token URL must match, or the connector is `egress_denied` |
| `VIBESOAR_CONNECTOR_EGRESS_DENIED` | API, worker | The KNOTS service networks (database, Keycloak, the API's own network, the management LAN). Always set it in production: a listed network never lifts these (CN-040 change, CN-R4). Loopback, link-local (`169.254.169.254`), multicast and unique-local IPv6 are denied by default unless the allowlist names them |
| `VIBESOAR_ENVIRONMENT` | API, worker | `production` (the default) makes the allowlist mandatory; `local` uses the demo default (`mock-world`, `localhost`, loopback) |
| `VIBESOAR_CONNECTOR_CA_FILE` | API, worker | Optional: a PEM bundle of the bank's CAs, trusted besides certifi's bundle for connector egress only (next section) |

Before connecting, the broker resolves the host, checks every address against the denied ranges and pins the connection to the checked address (no DNS rebinding); it never follows a redirect and never uses a proxy from the environment. This is one layer. **The second, independent layer is the network:** give every worker host (and the API, which calls the products for the catalog, health, JIT and the firewall module) an egress firewall that allows exactly the product endpoints of the allowlist on 443 and denies everything else, including the metadata service, the database network from the worker's connector side and any open proxy on an allowed host. Review both lists together whenever an instance is added; an allowlisted host that is itself an open proxy defeats the first layer only (CN-T6).

### Internal products: the bank's CA (`VIBESOAR_CONNECTOR_CA_FILE`, AN-037)

A bank's internal products (its OpenCTI, its SIEM, its CMDB) carry certificates of the bank's own CA, which certifi's public bundle does not know. Connector transports trust only certifi's bundle unless `VIBESOAR_CONNECTOR_CA_FILE` names a PEM bundle of the bank's CA certificates, which they then trust **in addition to** certifi's bundle (never instead of it). Never `SSL_CERT_FILE`, `SSL_CERT_DIR` or `REQUESTS_CA_BUNDLE`: the connector transports ignore the environment's CA settings.

| | |
|---|---|
| Where | API and every worker, the same file. Mount it read-only from the configuration management or the secrets platform's PKI distribution, for example `/run/knots/connector-ca/bank-ca.pem` (the homelab mounts `infra/homelab/connector-ca/` there, `docs/homelab.md` section 13). Only CA certificates: the root and the issuing CAs of the products' certificates |
| What it widens | Connector egress only: the broker's pinned transports, OAuth token calls and the code connectors' transports. Keycloak (`VIBESOAR_OIDC_*`), the secrets provider (`VIBESOAR_SECRETS_CA_FILE`, section 8.4) and the browsers are unaffected. The egress allowlist and the denied ranges still decide *which* hosts are called; the CA file only decides whose certificates are believed |
| Checks that stay | The hostname check against the certificate's names, a verified chain, TLS 1.2 or later, no redirects, no proxy from the environment |
| At start | The file is read and checked when the process starts; the start log names each CA by SHA-256 fingerprint (`connector CA file loaded`), never the path or the content. A bad file **stops the process** with its reason code, never a fall back to certifi only |
| `/readyz` (AN-052) | Both name the CAs they trust by fingerprint: the API in `checks.connectorCa` (`sha256:<hex>,sha256:<hex>`), the worker in `connectorCa` (a list); nothing without a CA file. Every probe checks the file again. A file that fails now (deleted, replaced, a CA expired) answers on the API `connectorCa: refused:<code>` with status `degraded`, on the worker the warning `connector_ca_refused:<code>`; both stay 200, because the transports keep the bundle checked at start and only connector egress is concerned (NFR-12). Fix the file before the next restart: that start refuses it. Compare the fingerprints with `openssl x509 -in <file> -noout -fingerprint -sha256` (without the colons, lower case) |
| Scenario children (AN-052) | The worker's connector, flow and notebook scenario children get a **copy of the bundle the worker checked at start**, written into each child's private directory, never the mounted file: a file changed after the start reaches no child before the worker is restarted |
| Rotation | Add the new CA to the bundle before the products switch to certificates it issued, restart the API and the workers (the file is read at start), check the fingerprints in the start log or on `/readyz`, switch the products, then remove the old CA and restart again. Review the bundle with the allowlist whenever an instance is added |

The reason codes (`VIBESOAR_CONNECTOR_CA_FILE refused: <code>`):

| Code | The file |
|---|---|
| `connector_ca_unreadable` | cannot be read by the process (missing, a directory, no permission) |
| `connector_ca_too_large` | is larger than 1 MiB |
| `connector_ca_private_key` | holds a private key: the wrong file was mounted; remove the key and rotate it |
| `connector_ca_malformed` | holds something other than `CERTIFICATE` blocks, or a block that does not parse |
| `connector_ca_no_certificate` | holds no certificate |
| `connector_ca_not_a_ca` | holds a certificate that is not a CA (for example the product's own server certificate) |
| `connector_ca_not_valid_now` | holds a CA certificate that has expired or is not valid yet |

**Only the bank's CA, without the public ones.** Today the file always adds to certifi's bundle. A deployment whose products all carry the bank's certificates, and which wants connector egress to believe nothing else, needs a follow-up setting (for example `VIBESOAR_CONNECTOR_CA_MODE=replace`, refused unless the file is set); it is not built. Until then the egress allowlist and the network egress firewall above keep connectors to the listed hosts.

### Least privilege per instance

Each instance has its own service account in the product, its own secret in the secrets provider (`<connector id>/<slot>`, section 8.2) and only the API permissions its PROD definition's named requests need:

- **Read-only sources** (`defender-xdr`, `sentinel`, `fortianalyzer`, `entra-id-protection`, `report-phishing`, `servicenow-cmdb`, ...): read permissions of the alert, log or inventory API only, for example `SecurityAlert.Read.All` for Defender XDR's `alerts_v2`. Never a write permission: a definition cannot use one (every `effect: read` request is a `GET` or carries a purity proof), and the product must refuse it as well.
- **Connectors with actions** (`defender-endpoint`, `fortigate`, `active-directory`, `entra-id`, `defender-office`, `fortinac`, `tenable`, `anyrun`, ...): the read permissions plus exactly the write permissions of the actions in PROD (for example `Machine.Isolate` and `Machine.Read.All` for `endpoint.isolate` v2). Scope them in the product where it can (device groups, OUs, address groups, mailboxes). A new action in a definition needs the owner approval in KNOTS **and** a permission change in the product, by the product's owner: KNOTS never grants itself a permission.
- **Tier 0** (`cyberark`, `entra-pim`): code connectors (K3), outside this life cycle; see section 9 and ADR 0005.
- List the permissions per instance in the bank's CMDB next to the service account, and recertify them with the definitions' evidence bundles once a year.

### The emergency stop

Any platform admin or SOC lead stops a connector at once, with a reason. Since NB-060 that is the source stop on the capability page: **Platform › Capabilities → the capability → the source's notebook → Source → Stop at once…** (section 18; the old connector pages redirect there). It writes the same stop row as the connector route `POST /connectors/{id}/emergency-stop`, so it holds under `notebooks` and `content` alike. Every call to its instance stops in every process within one poll (5 s), its context sections show `unavailable`, the intake of the source stops, and the notebook page shows "… is stopped: KNOTS sends nothing to it". The stop is one audit record (`source.stopped` from the capability page, `connector.emergency_stopped` from the connector route) with the justification; nothing is noted on a work item (BD-001). **Another person resumes it** (Resume, with a reason; the person who stopped it cannot). Use it when a connector misbehaves in PROD (wrong objects, a flood of requests, a suspected compromise of the product) before diagnosing anything; then mark the version degraded and roll back, or fix it through the life cycle.

Watch for a stop that was not announced: alert on every `connector.emergency_stopped` and `source.stopped` in the SIEM export, and on the intake lag of a source (`vibesoar_signal_source_lag_seconds`), so a stop cannot be used to blind detection unseen (CN-T17).

### Break-glass without the web app (`vs-connectors`)

When nobody can sign in (IdP down) and a connector definition must change now (under `content`; for the notebooks, `vs-notebooks` in section 18), on the host with the **database owner role**, with the audit checkpoint key available (`VIBESOAR_AUDIT_SECRETS_FILE`, `VIBESOAR_AUDIT_CHECKPOINT_FILE`):

```sh
uv run vs-connectors stop --connector defender-endpoint --reason "INC-… isolations of the wrong machines"
uv run vs-connectors activate --connector defender-xdr --version 2 --reason "v3 drops alerts; IdP down"
```

- `stop` is the emergency stop above; a person resumes it in the web app once sign-in works.
- `activate` re-activates a version that was in PROD before, if its compiled value still hashes to its record and passes today's kinds and guardrails. It never passes a `restorePrevious: blocked` of a later promotion (CN-040 change, CN-R3).
- Both write `connector.break_glass`, chain it into the audit trail at once and sign an audit checkpoint; without the checkpoint key nothing changes (exit 2). A banner shows until a second admin acknowledges it through the life cycle (the next promotion or rollback).
- Afterwards: `uv run vs-audit verify`, a written justification in the bank's change record, and the normal life cycle for the real fix.

### Before a release (`vs-connectors check`)

```sh
uv run vs-connectors check     # every PROD definition against the new code; also recompiles from git
```

Run it with the new release's code before the deploy. A definition that would no longer compile, or no longer passes today's kinds and guardrails, fails the check (exit 1): fix it through the life cycle first (or take the release's proposed version, `connector.upgrade_proposed`) instead of failing at start, where the connector would be `unavailable` (fail closed).

### A TAXII server of the bank's own (AN-038)

`taxii-cti` reads any TAXII 2.1 API root once its **root-relative** notebook version runs. That version, `content-versions/detection-taxii-cti-any-root/`, replaces `capabilities/detection/capability.yaml`, `bronze/bronze-taxii-cti*.ipynb` and their `scenarios/` in the content repository. Its `connectors` instance then names the API root in `endpoint.url` and the collection in `readCollections` (`config/connectors/README.md`, "A bank's own TAXII server"). Steps:

1. **Secret.** Store the server's reader token in the secrets provider under the instance's reference (`taxii-cti/<instance id>/api-token`; `taxii-cti/api-token` is the mock world's). Add the host to `VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST`, and set the CA bundle for an internal CA.
2. **Notebooks.** Commit the version's files over `capabilities/detection/`, then run the notebook life cycle (section 18): sync, deploy both Bronze notebooks to TEST with the justification. TEST reads the mock world's OpenCTI-like tenant at its own API root, with that server's collection as the instance's `readCollections`. The candidate changes its endpoint, so the read shadow cannot compare it with PROD and waits with `shadow_insufficient`: request the audited waiver of the read shadow (ADR 0018, K7 amendment, AN-048) with a reason, approved by a second person with the promotion right. Then the owner approval, then the promotion by a second admin.
3. **Instance.** Commit the `connectors` version with the new `taxii-cti` instance (and without `taxii-cti-publish`, or with it switched off), then follow the ADR 0017 life cycle (section 14): sync, TEST with the justification, the impact report (`endpoint.url` and the attributes are `wider`), the owner approval, the promotion by a second admin. Promote the notebooks and the instance one right after the other. In between, the reads fail and Silver only lags (degraded, never wrong data).
4. **Check.** `scheduled_reads` for `taxii-cti`: `succeeded`, and `cursor_instance_id` is the new `instanceId`. The first read after the switch goes 30 days back, once. Silver rows and `cti.<instance>` name the new instance. The old instance's indicators no longer match, and its switch-off is one audit record (`cti.instance_switched_off`).

Rollback: promote the previous `connectors` version and notebook versions. The previous instance's cursor is no cursor any more, so its next read also goes 30 days back once, and its indicators match again.

### The CTI read cursor and the TLP mapping (AN-062)

**The cursor is the TAXII server's.** The scheduled read of `taxii-cti` stores the newest `X-TAXII-Date-Added-Last` the server sent (`scheduled_reads.cursor_at`, the server's clock) and asks for `added_after` that time less 300 s (`VIBESOAR_SILVER_SCHEDULE_OVERLAP_SECONDS`). The cursor only moves forward; an empty read, a server that sends no such header and a failed read keep it, and a header KNOTS cannot read fails the read (`envelope_invalid`). The first read after the AN-062 release goes 30 days back once (the cursor before it was the worker's clock), so objects a server with a slow clock added in the old gap are read then. Check: `cursor_at` for `taxii-cti` is not equal to `succeeded_at` after two reads.

**A backlog larger than one read.** A read of more than `maxPages` pages (200 of 500 objects in the shipped definition) since the cursor fails with `too_many_pages` on every run and the cursor stays: the scheduled read is `failed`, the source is degraded for Detection, and the CTI sources page shows the code in `lastRun` with one `cti.ingested` failure record per run. It does not resolve itself. Narrow the read (a new definition version with a tighter `match[type]`, or ask the server's owner to split the collection) through the life cycle. A read that keeps the pages it read and moves the cursor part of the way is a follow-up (AN-062 summary).

**The TLP mapping** of `cti.yaml` (`tlp.mapping`, the `detection` domain) reaches Silver from the version in force: a new version applies to the next Silver run, without a restart. It can only raise a classification: the validation refuses an entry below its floor (`cti_mapping_lowers`) and any TLP:RED entry (`cti_red_mapped`); TLP:RED stays refused at Silver whatever the mapping says. If Silver ever finds such an entry anyway, or the worker has no `detection` version loaded, `taxii-cti`'s Silver fails closed (`tlp_mapping_invalid`, `detection_not_loaded`) and only lags.

**Rows already in Silver keep the classification they were stored with.** A raised mapping applies to the versions Silver stores after the promotion: a new version of an object, or one the next read observes again (its upsert raises a classification, never lowers it). KNOTS has no way to run Silver again over Bronze for rows it accepted: the reprocessing of section 16 (LY-020) sends only the items a flow rejected through the signal intake. To raise older indicators, ask the producer to publish new versions, or record in the change why the older rows may stay at the lower classification until they expire.

### The demo reset's step `capabilities` (formerly `connectors`)

Since NB-060 the reset's steps `flows` and `connectors` are one step, `capabilities` (both old names still run it; section 2.1). It commits `capabilities/` instead of `connectors/`, and activates the shipped connector definitions as version 1 in PROD as before (the baseline activation by KNOTS, `connector.baseline_activated`), next to the shipped request notebooks. The demo's first real changes are notebook versions now (`make demo-capabilities CHANGES=yes`, section 18), not connector definitions. `scripts/demo_connectors.py --changes` commits only into the host's `var/flows-repo`, which the stack no longer reads, so the stack cannot read its versions' files (`409 repository_unavailable`, replays `files_unavailable`).

**If every connector is `unavailable` after a reset** (`/readyz` lists `connector_unavailable:<id>`, the versions degraded with `load_refused`, check `record_missing`): the worker polled before the audit writer had chained the baseline's records. With the CN-040 change the processes wait for a record that is still in the outbox instead of refusing it; without it, restart the worker and the API once the audit writer has caught up (they then load the versions); the versions keep their `degraded` mark until the next promotion of each definition.

## 16. Layers

Bronze, Silver and Gold ([ADR 0019](adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md)): KNOTS keeps a short-lived, sealed copy of every item its connectors fetched (Bronze, `bronze_events`), next to the signals (Silver) and the work items (Gold), all in PostgreSQL. An external backend (the Databricks adapter) is optional and only ever holds a **copy**. The modules: [`vibesoar_layers`](../packages/layers/README.md) (store, seals, purge, `vs-layers`), [the conformance suite](../packages/layers/src/vibesoar_layers/conformance/README.md), [the Databricks adapter](../packages/layers-databricks/README.md), [the reference of the Databricks side](../infra/lakehouse/databricks/README.md). The threats and their tests: [threat model section 16](threat-model.md).

### Retention and the byte budget

| Setting | Default | Bounds | What |
|---|---|---|---|
| `VIBESOAR_BRONZE_RETENTION_DAYS` | 14 | 1 to 90 | Unlinked items; the daily purge drops whole days. Items of signals linked to a work item are copied to `bronze_evidence` first and kept as long as the work item. Canary (`testing`) items: 2 days, fixed. Seals: 10 years, like the audit trail |
| `VIBESOAR_BRONZE_MAX_BYTES_PER_SOURCE_DAY` | 2 GiB | 1 MiB to 64 GiB | Per source and UTC day. Beyond it a row keeps its metadata and hash without the payload (`payload_dropped: budget`), audited once per source and day (`bronze.budget_exceeded`) and shown on Platform → Pipeline |
| `VIBESOAR_BRONZE_ENABLED` | `true` | | The emergency switch (below) |

A process refuses to start with a value outside its bounds; the error names the variable, never the value. Set the same values on the API and every worker. A **longer retention is a widening**: write it down with the CISO office's approval in the bank's change record (the ADR 0017 domain `layers` will make it owner-approved content, CF-056). Size the database for about 1 KiB per item after compression and the retention (ADR 0019 3.2): 0.5 GiB a day for 10 sources at 50,000 items a day.

The purge and the partition task run in the worker (daily and every hour). Both take a lock on `bronze_events` and give up after 2 s when a long reader holds the table (LY-040 change, LY-R5); they try again on their next run, and the intake never waits for them. If the purge logs `deferred` for more than a day, find the long reader (`pg_stat_activity`: usually a `vs-layers verify` over a wide window) and run `verify` over shorter windows.

### Seals and `vs-layers verify`

Every hour the worker seals the hour before last per source: one `bronze_seals` row (count and root hash over `(id, payload_sha256)`) and one `bronze.sealed` audit record, so each seal is in the hash chain and its signed checkpoints. Every read re-hashes the rows and compares the hour with its seal (replay, reprocessing, the raw view, shipping). Check the store like the audit trail:

```sh
uv run vs-layers verify --from 2026-10-21T00:00:00Z --to 2026-11-04T00:00:00Z   # exit 0: every hour intact
uv run vs-layers stats                                                            # counts per source and day
```

One JSON line per failed hour (`payload_hash`, `payload_bytes`, `seal_count`, `seal_root`, `partition_missing`, `unsealed_hour`), each also written as `bronze.integrity_failed`, and a summary; exit 1 if an hour failed. Run it **daily** over the last two days (a cron job next to `vs-audit verify`, section 10) and over the whole retention before an audit. A failed hour is a security incident: open one, keep the database as it is (a snapshot), compare the seal with its `bronze.sealed` record in the audit trail and with the product's own record of the items (the product is the system of record), and never "repair" a row. `unsealed_hour` right after a worker outage only means the seal task has not caught up: run `verify` again after the next hour.

### Reprocessing

When a PROD flow version rejected items it should have taken (a vendor changed a field), and a fixed version is in PROD: a **platform admin** requests it on the flow page (**Reprocess rejected items**: the window within the retention, the reason, a justification of 20 to 2000 characters), and a **SOC lead who did not request it** approves it (**Approve**, with their own session; a SOC lead switches the role on first, LV-041). Only rows the older PROD version rejected are sent again through the intake with the version the SOC lead approved; a chunk decided by any other version, or by the built-in normaliser because the flow was switched off, stops the run with `prod_changed` (LY-040 change, LY-R6), and the earlier chunks stay. New signals are marked late in their lineage; nothing stored is rewritten. Every step is one audit record with the justification (`flow.reprocess_requested`, `_approved`, `_rejected`, `_finished`); there is no activity entry (BD-001). A run whose worker died stays `running` (LY-R24): check the worker, then request a new run (the ids are the same, so nothing is stored twice).

### The emergency switch `VIBESOAR_BRONZE_ENABLED=false`

Set it on every worker and restart them when Bronze itself endangers the intake (a database near full, a defect in the writer). The intake then stores signals exactly as before Bronze (the equivalence test of LY-011), the worker's `/readyz` warns `bronze_disabled`, Platform → Pipeline shows a notice, and the canary step `bronze_recorded` is skipped. Items fetched while it is off have no Bronze copy ("not recorded" in the lineage), so no replay, reprocessing or raw view for them. Record the switch with its reason in the bank's change record, and switch it back as soon as the cause is fixed. Never use it to hide data: the switch itself is visible on every readiness check and on Platform → Pipeline.

### Activating an external backend

Nothing leaves the deployment until an external backend is **activated** (LAYERS L14, LG11), and CID never does (the cap is `confidential`; `cid` sources stay home). Before: the bank's outsourcing assessment (FINMA Circular 2018/3, DORA Art. 28 to 30) in its change management, the reference of the Databricks side applied by the bank (`infra/lakehouse/databricks/`), the instance configured (`VIBESOAR_LAYERS_DATABRICKS_*`, the workspace host and the token host on `VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST`), the shipper's client secret in the secrets provider (`layers-databricks/api-token`), and the workers on the image variant `knots-backend:<tag>-lakehouse` (the default and air-gapped images carry no lakehouse code).

1. **The report key.** A secret of its own, at least 32 bytes, in the secrets provider under `VIBESOAR_LAYERS_REPORT_KEY_REF` (default `layers/conformance-report-hmac-key`), readable by the API, the workers and the operator who runs the suite. It is **never** the audit checkpoint key (LY-040 change, LY-R9). The demo's dev secrets carry one.
2. **The conformance run**, in a worker of the deployment, with the TEST catalog on a TEST deployment first: `vs-layers conformance --backend databricks --environment deployment --output report.json` (exit 0: every case passed; the report is signed with the report key). The report is for exactly this adapter version and configuration hash: any change of either needs a new report.
3. **Upload** by a platform admin: `POST /api/v1/layers/backends/databricks/conformance-reports` with the file's content as the body. The API checks the hash and the signature (`signatureVerified`); an unverified report never activates.
4. **Owner approval** by an `approver` of `ciso-office` who did not upload it: `POST …/approve-owner` with the report's id and configuration hash and a justification that names the outsourcing assessment.
5. **Activation** by **another** platform admin than the uploader: `POST …/activate` with the report, the owner approval, the instance id, `outsourcingAssessmentConfirmed: true` and the justification. One owner approval is good for one activation, and never for a reactivation after a deactivation (LY-040 change, LY-R7).
6. **Check**: within a minute the worker loads it (only an activation with its own `layers.backend_activated` audit record, whose report verifies again with the report key, LY-R8), shipping starts (Platform → Pipeline: files and lag per source), and the next canary round passes its step `bronze_shipped`. A failed step marks the **backend** degraded, never a flow; detection never waits for the lakehouse.

Every step is one audit record carrying its justification (`layers.conformance_uploaded`, `layers.backend_owner_approved`, `layers.backend_activated`), and no activity entry. The e2e run does all of this against the mock world's model (`e2e/tests/08-layers.spec.ts`): it runs the suite inside the worker container, which needs the worker on the `-lakehouse` variant and `VIBESOAR_LAYERS_DATABRICKS_SECRETS_FILE` pointing at the stack's dev secrets.

**Monthly**: `vs-layers conformance --backend databricks --case purge_effective` (no report is written) proves that the lakehouse deleted what is older than the retention; put it in the operations calendar with an owner, and treat a failure as an incident with the provider.

### Deactivation

Any platform admin, at once: **Platform → Pipeline → Deactivate databricks**, with a reason (a justification is optional). Shipping stops at the next upload; a ship run already under way finishes its current files (LY-R20). The built-in store goes on unchanged: nothing operational depends on the lakehouse. Unshipped rows stay in the spool until the local purge; those of an inactive backend are not shipped again without a new activation (a new report, a new owner approval).

### Decommission

After a deactivation, when the bank ends the use of the lakehouse copy (the exit of ADR 0019 section 7):

```sh
uv run vs-layers decommission --backend databricks
```

It refuses an active backend and `builtin`; it prints the `DELETE` and `VACUUM … RETAIN 168 HOURS` statements the bank's operator runs (KNOTS holds no `MODIFY` on the lakehouse), the count of rows the lakehouse still holds, and writes one `layers.decommissioned` audit record. Run it again after the bank's retention job and the 7-day `VACUUM` horizon: exit 0 only when the count is 0. Keep both outputs with the exit record. Clones and exports the bank's people made are outside KNOTS (the bank's data governance).

### Encryption at rest and separate DBA duties

`bronze_events` and `bronze_evidence` hold raw client data, CID included, for 14 days and for the life of a case. They rely on the database's encryption at rest like every table (section 6, "Further database protections": the data directory on an encrypted volume; section 7: encrypted backups); nothing in KNOTS decrypts or re-encrypts them. The raw view, the row level security and the seals protect against the application's roles, **not** against a database superuser, who reads every row (LY-T1). Therefore:

- the database's superuser and owner credentials belong to the DBA team, not to the KNOTS platform admins, and are used through the bank's PAM with recorded sessions;
- every superuser session is logged by PostgreSQL (`log_connections`, `pgaudit` for `ROLE` and `DDL`) to the SIEM, and reviewed by the second line;
- the application uses `app_rw` only; `vs-layers verify` and the audit trail detect changes made behind the triggers, they do not prevent reads;
- restores of a backup into another environment drop `bronze_events` and `bronze_evidence` first, unless the restore is itself an evidence copy under the bank's legal hold.

## 17. Screenshots and files in comments

Comments carry screenshots and documents ([ADR 0023](adr/0023-attachments-in-comments.md)). Images are re-encoded by the API; documents are stored as `scanning` and released by the worker's scan. The modules: [`vibesoar_attachments`](../packages/attachments/README.md) (sniff, re-encode, scanners), [the API](../apps/api/src/vibesoar_api/activity/README.md), [the scan task](../apps/worker/src/vibesoar_worker/attachments/README.md). The threats and their tests: [threat model section 17](threat-model.md).

### Settings (API and every worker, the same values)

| Setting | Default | Production | What |
|---|---|---|---|
| `VIBESOAR_ATTACHMENT_SCANNER` | `none` | `clamd` | `none`: documents are refused (`attachment_scanner_missing`), images still accepted. `mock`: the demo only (flags the EICAR test string, nothing else); the demo compose file and the homelab set it. `clamd`: ClamAV's daemon |
| `VIBESOAR_ATTACHMENT_CLAMD_ADDRESS` | `unix:///run/clamav/clamd.sock` | the socket | `unix:///…` (preferred: a volume shared with the clamd container) or `tcp://clamd:3310` on the internal network only. clamd speaks no TLS (NFR-09): never route it over a network you do not control |
| `VIBESOAR_ATTACHMENT_CLAMD_TIMEOUT_SECONDS` | 30 | 10 to 15 | One scan's limit. The worker scans one job at a time, so a shorter timeout keeps other tasks moving during an outage |
| `VIBESOAR_ATTACHMENT_CLAMD_MAX_BYTES` | 25 MiB | 25 MiB | Must not exceed clamd's `StreamMaxLength` (below); a larger document is held as `failed` at once |

**Go-live check:** `VIBESOAR_ATTACHMENT_SCANNER=clamd` on the API **and** every worker (a deployment copied from the demo compose file still says `mock`, threat model AT-T11), the worker's log shows `attachment.scanned` with `scanner=clamd`, and the EICAR test below is blocked.

### The ClamAV service

One `clamd` per site, next to the workers, from the bank's registry (the official `clamav/clamav` image of a long-term-support release, pinned by digest like every image, NFR-10). Only the worker talks to it; the API never does.

- **clamd.conf:** `LocalSocket /run/clamav/clamd.sock` (a volume mounted into the worker as well), or `TCPSocket 3310` without a published port; `StreamMaxLength 25M` (at least `VIBESOAR_ATTACHMENT_CLAMD_MAX_BYTES`); `MaxFileSize 25M`, `MaxScanSize 100M`; `AlertOLE2Macros yes`, `AlertBrokenExecutables yes`; `LogClean no` (clamd logs no file names here anyway: KNOTS streams bytes with `INSTREAM`, never paths).
- **No internet:** turn the image's own `freshclam` off (`CLAMAV_NO_FRESHCLAMD=true` for the official image) or point it at the bank's mirror (below). Never let it reach `database.clamav.net` from a production network (NFR-01).
- **Resources:** clamd holds the signatures in memory: plan 3 to 4 GiB RAM for it, and twice that for a moment while it reloads them.
- **Health:** `echo PING | socat - UNIX-CONNECT:/run/clamav/clamd.sock` answers `PONG`; `echo VERSION | socat - UNIX-CONNECT:/run/clamav/clamd.sock` names the daily signature version and its date.
- **Outage:** the worker retries a document three times (5, 25 and 125 s) and then holds it as `failed`; it is never served while held, and every other task keeps running. Alert on `increase(vibesoar_attachment_scans_total{outcome="failed"}[1h]) > 0` (worker `/metrics`); the health page does not count held files yet (AT-007).

### Signature updates without internet

ClamAV's databases (`main.cvd`, `daily.cvd`, `bytecode.cvd`) are signed by their publisher; clamd refuses a file whose signature does not verify. Bring them in like any other software update of the bank:

1. **On the connected update machine** (outside the production network): Cisco's `cvdupdate` (`pip install cvdupdate`, `cvd update`) downloads the current databases into its directory, at most a few times a day.
2. **Transfer** through the bank's file transfer gateway (malware scan, four-eyes release, as for every inbound file).
3. **Serve them inside:** either as a private mirror (an internal HTTPS server; `freshclam.conf`: `PrivateMirror https://clamav-mirror.bank.example`, `ScriptedUpdates no`) that each site's `freshclam` polls, or copy them straight into the clamd volume (`/var/lib/clamav`).
4. **Check and reload:** `sigtool --info /var/lib/clamav/daily.cvd` prints the build time and `Verification OK`; then `echo RELOAD | socat - UNIX-CONNECT:/run/clamav/clamd.sock` (or wait for clamd's `SelfCheck`).
5. **Freshness:** alert when the daily version that `VERSION` reports is older than 2 days. A stale database is not an outage: scans go on and the files are served when clean, so the alert is the only signal.

**EICAR test** after each update and at go-live: post a comment with a `.txt` file holding the EICAR test string (build it from pieces, as `e2e/src/files.ts` does; never store the file on a share) on a test work item. The document must show "Blocked: flagged by the virus scanner" with the signature, the work item must get the system note, and the audit trail one `comment_attachment.infected` record.

### Releasing held files

A document held as `failed` (scanner outage, three failed tries) is scanned again by deferring its job once more (`failed -> clean | infected` is allowed; a second failure writes no second record). As `vibesoar_app` (`app_rw`) with system scope, the way the worker reads the table (the owner and the read-only role see no row):

```sql
BEGIN;
SELECT set_config('vibesoar.max_classification', 'cid', true),
       set_config('vibesoar.ticket_grants', '', true),
       set_config('vibesoar.system_scope', 'on', true);
-- what is held: ids, sizes and hashes only, never names
SELECT id, ticket_id, size_bytes, sha256, created_at FROM comment_attachments
 WHERE scan_status = 'failed' ORDER BY created_at;
-- queue each one again (one waiting job per file: the lock is its idempotency key)
SELECT procrastinate_defer_jobs_v1(ARRAY[ROW('attachments', 'vibesoar.attachments.scan_attachment', 0, NULL,
         'scan:' || id || ':' || sha256, jsonb_build_object('attachment_id', id::text), NULL)
         ::procrastinate_job_to_defer_v1])
  FROM comment_attachments WHERE scan_status = 'failed';
COMMIT;
```

Release only after the scanner is healthy again (`PING`, `VERSION`). Never set `scan_status` by hand: the trigger refuses it outside system scope, and a file marked clean without a scan would be served.

### Database sizing

Files live in PostgreSQL (`comment_attachments.content`, `bytea`, stored out of line by TOAST); there is no other storage, and backups and encryption at rest are the database's (sections 6 and 7). Retention follows the work item.

| Use | Per day | Per year |
|---|---|---|
| 20 screenshots at 300 KiB (the ADR's example) | 6 MiB | about 2 GiB |
| 100 screenshots at 300 KiB and 20 PDFs at 1 MiB (a busy SOC) | 50 MiB | about 18 GiB |

The ceiling per person is the byte budget of 200 MiB decoded per hour (`429 rate_limited` beyond it).

Re-encoded screenshots are about the size of the upload (within 2×); PDFs and Office files are stored byte for byte. Add the same again for each backup generation you keep. Measure it monthly:

```sql
SELECT pg_size_pretty(pg_total_relation_size('comment_attachments'));        -- as the owner: size only
```

and, in system scope as above, `SELECT kind, count(*), pg_size_pretty(sum(size_bytes)) FROM comment_attachments GROUP BY kind;`. Alert at 80 % of the volume like for every table.

### The proxy's body limit

A comment with files is one request of up to about 27 MiB (20 MiB of files, base64 adds a third). The web container's nginx (`infra/docker/nginx.conf`) takes 32 MiB on `POST /api/v1/tickets/<id>/comments` only and 1 MiB everywhere else. Every proxy in front needs at least 32 MiB **for that route**:

- **The homelab's Caddy** (`infra/homelab/Caddyfile`) sets no `request_body` limit, so it passes the request unchanged; Caddy has no default limit.
- **Your own reverse proxy in front of the homelab** (docs/homelab.md section 11, for example nginx proxy manager): its limit is not in this repository. Check it on the proxy: `docker exec <proxy container> nginx -T 2>/dev/null | grep -n client_max_body_size` lists every value (nginx's own default is 1 MiB; nginx proxy manager sets a high value in its main `nginx.conf`, and a proxy host's "Advanced" field can lower it). If it is below 32 MiB, add `client_max_body_size 32m;` to the "Advanced" field of the proxy host of the web app's name.
- **Test it end to end** through the proxy: `head -c 30000000 /dev/zero | curl -sk -o /dev/null -w '%{http_code}\n' -X POST -H 'Content-Type: application/json' --data-binary @- https://<web name>/api/v1/tickets/SEC-INC-48213/comments`. Any answer from KNOTS (401, 403 or 422) means the body got through; `413` from the proxy (an HTML page, not KNOTS's JSON) means the proxy's limit is lower.

## 18. Capabilities and notebooks

Since NB-060 every capability is a data product with its own notebooks ([ADR 0021](adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md), [capabilities/README.md](../capabilities/README.md)): Bronze notebooks fetch from the products, Silver notebooks turn the sealed items into records, one Gold notebook per capability emits the datasets of its data contract, and Decide, Enrich and Act notebooks make decisions, add context and run actions. Each step is a notebook in `capabilities/<capability>/`, with the life cycle of flows and connectors. Platform › **Capabilities** shows one page per capability. The modules: [`vibesoar_api.notebooks`](../apps/api/src/vibesoar_api/notebooks/README.md) (life cycle, source stop, switch, `vs-notebooks`), [the kernel host](../apps/worker/src/vibesoar_worker/kernels/README.md), [the Gold runtime](../apps/worker/src/vibesoar_worker/capability_data/README.md), [Bronze on notebooks](../apps/worker/src/vibesoar_worker/connectors/README.md), [the capability pages](../apps/web/src/capabilities/README.md). The notebook editor is ADR 0022 (`infra/editor/`).

### What runs by default

| Setting | Compose default | What |
| --- | --- | --- |
| `VIBESOAR_CONNECTOR_SOURCE` | `notebooks` (API and worker, the same value) | Products are read through the PROD Bronze notebooks in their kernels, and actions run through the PROD Act notebooks. `content` is the rollback (below). `notebooks-baseline` (the shipped notebooks, no database) is for the test suites |
| `VIBESOAR_KERNELS_ENABLED` | `true` | The kernel host. `notebooks` switches it on in the worker in any case |
| `VIBESOAR_NOTEBOOKS_BASELINE_ON_START` | `true` | On a fresh database, the shipped request notebooks (Bronze intake, Bronze requests, Act) become version 1 in PROD, activated by KNOTS (`notebook.baseline_activated`). The shipped connector definitions (`connectors/`) are activated as before (`VIBESOAR_CONNECTOR_CONTENT_BASELINE_ON_START`). They give `health` and `describe`, which the broker sends directly without a kernel (ND7), and they are the versions that `content` reads |
| `VIBESOAR_SILVER_RECORDS_ENABLED` | `true` (worker) | The Silver runtime writes `silver_records` |
| `VIBESOAR_SILVER_SCHEDULE_SHADOW` | `detection,identity,ueba,firewall_policy,ticketing` (worker) | The scheduled reads of the sources these capabilities' Gold consumers depend on run before the switch, so the equivalence runs compare on fresh Silver. Once a capability is on `gold`, its reads run anyway |
| `VIBESOAR_FLOWS_REPOSITORY` | `/var/lib/knots/content.git` | The content repository: a bare repository in the volume `content-repo`, written by the API (a draft's submit) and read only by the worker |

**The capability switches** (`capability_switches`, `legacy` or `gold`): after the demo reset, Detection, Identity, UEBA, Firewall policy and Ticketing are on `gold`. Sandbox stays on `legacy`, because it has no Gold consumer until NB-092. A capability without a switch row is `legacy`.

### The kernel host and its limits

Kernels run in the worker, in the flow sandbox in mode `kernel` (`python -I -m knots.sandbox kernel`): Landlock ABI 6 or later, seccomp without `bind` and `listen`, no network, an empty environment, a private directory. On a host without Landlock the launcher fails closed: the kernel does not start (`kernel_unavailable:<kernel id>` on `/readyz`), and the source's reads fail as `connector_unavailable`, which degrades its context sections. There is no fallback to the connector definition (CG18). The host check is the one of section 13, "The worker host can sandbox flows".

| Kernel | Id | Lives |
| --- | --- | --- |
| Bronze intake | `intake:<source>` | while its PROD notebook is active; ticked every poll (5 s) |
| Bronze requests | `requests:<source>` | from its first call; stopped after `VIBESOAR_KERNELS_IDLE_MINUTES` (15) without a call |
| Gold | `gold:<capability>` | while its PROD `gold.ipynb` is active; ticked after a Silver change (debounced 200 ms) and on its schedule |

Act notebooks have no long-lived kernel: a declarative one (one declared request) is sent by the broker, and a script form runs in a fresh sandboxed process per action run.

| Setting (`VIBESOAR_KERNELS_*`) | Default | What |
| --- | --- | --- |
| `MEMORY_MB` | 512 | `RLIMIT_AS` of a kernel |
| `RSS_LIMIT_MB` | 256 | above it, the host kills the kernel and starts it again |
| `CPU_SECONDS` | 3600 | `RLIMIT_CPU`, the budget for a kernel's 24 h life (the run mode's 95 s would end a kernel after about 17 h, NB-003) |
| `RESTART_HOURS` | 24 | the daily restart, so no state lives longer |
| `IDLE_MINUTES` | 15 | the idle stop of a requests kernel |
| `QUEUE` | 4 | calls waiting per kernel; beyond it `kernel_busy` at once, which degrades one context section |
| `TICK_TIMEOUT_SECONDS` | 20 | a tick without a caller's timeout. An intake tick has `VIBESOAR_SIGNALS_READ_TIMEOUT_SECONDS`, today's fetch timeout |
| `HEARTBEAT_SECONDS` | 3 | the lease heartbeat (below) |
| `BACKOFF_SECONDS`, `BACKOFF_MAX_SECONDS` | 1, 60 | the restart backoff, doubling, reset by the next answered tick |

A start is refused (`fd_budget`) near the worker's descriptor limit (`VIBESOAR_FLOWS_FD_RESERVE`). The Gold runtime has its own settings (`VIBESOAR_GOLD_*`: debounce 200 ms, tick timeout 5 s, at most 50,000 input records and 5,000 changes per source and tick).

**Sizing.** The demo has 17 intake kernels, up to 12 request kernels while warm and 6 Gold kernels: 35 kernels, measured at 1.4 GiB together (below). The RSS limit bounds each kernel at 256 MiB, and each holds at most 256 descriptors (60 measured). Size the worker host's memory with the measurement on the bank's own hosts, plus headroom for a burst of restarts.

### The lease

One worker process holds each kernel. It takes a lease in `kernel_leases` together with a session-level advisory lock, and renews it with a heartbeat every 3 s. Every other process, and the API, reaches the kernel through the `kernel_calls` queue. The API never runs a kernel.

- **A worker dies:** its database session ends, so its advisory locks go with it. Another worker takes its kernels at its next poll (5 s), not only after the lease TTL of 15 s.
- **A heartbeat fails** (twice the interval, a lost connection): the holder kills those kernels at once and gives the leases back. A tick sent meanwhile ends `lease_lost` or `kernel_unavailable` and counts as a failed read for the intake's breaker.
- **More workers** do not add kernels: each kernel has exactly one holder, so the memory budget holds with any number of worker processes.

### A stuck or killed kernel

The host handles these itself. A kernel that misses two ticks in a row, goes over its RSS limit, raises a `MemoryError`, crashes or breaks the protocol is killed and started again after the backoff. A new PROD version, a rollback and the daily restart replace it with a new process; a call in progress finishes on the old one first. A restart loses nothing: the cursor is the intake's, never in kernel memory, and a failed Gold tick writes nothing, so the next tick reads the same records again.

What to watch:

| Signal | Meaning |
| --- | --- |
| `knots_kernel_restarts_total{kernel,reason}` | restarts by reason (`missed_ticks`, `memory`, `crash`, `new_version`, `rollback`, `source_stop`, `daily`). Alert on `missed_ticks`, `memory` or `crash` more than 3 times an hour for one kernel |
| `knots_kernel_ticks_total{kind,outcome}`, `knots_kernel_tick_seconds`, `knots_kernel_rss_bytes{kernel}` | outcomes (`done`, `failed`, `not_run` with its code), duration, memory |
| `/readyz` warnings of the worker: `kernel_unavailable:<kernel id>`, `kernels_lease_down`, `gold_failing:<capability>`, `source_stale:<source>`, `bronze_unaccounted:<source>` | a held kernel that cannot start, no lease connection, a Gold that keeps failing, 3 ticks in a row without a successful fetch, sealed items without an outcome after 10 minutes. They never make the worker unready |
| `knots_gold_lag_seconds{capability}`, `knots_gold_last_success_timestamp_seconds{capability}` | Gold freshness; the capability page shows each dataset's freshness against its target |
| The notebook page, window **Kernel** | state, ticks, missed ticks, the last tick against its timeout, memory against its limit, restarts in 24 h, the queue; counts only |

What to do:

1. **One source misbehaves** (wrong items, a flood of requests, a suspected compromise of the product): stop the source at once (below). Diagnose afterwards.
2. **A notebook version misbehaves** (restarts after its promotion, refusals such as `request_undeclared` or `budget_exhausted` in the tick outcomes): a platform admin or SOC lead marks the PROD version degraded on its notebook page, with a reason. Any platform admin then rolls back to the immediately previous PROD version, with a justification, if that version passes today's checks and its replacement did not record `restorePrevious: blocked`. Anything else is a new version through the life cycle.
3. **A Gold keeps failing** (`gold_failing:<capability>`): its consumers keep the last Gold state, so only freshness degrades. If the data is wrong or stale for too long, switch the capability back to `legacy` (below).
4. **Every kernel fails** (the host lost Landlock after a kernel update, the worker image is broken): roll back to `content` (below), and fix the host.

Never kill a kernel process by hand to "unstick" it: the host restarts it anyway, and the restart is counted under `crash`, which hides the real cause.

### The source stop

Any platform admin or SOC lead stops a source at once: Platform › **Capabilities** → the capability → the source's Bronze card → its notebook → window **Source** → **Stop at once…**, with a justification (`POST /api/v1/capabilities/<capability>/sources/<source>/stop`). Within one poll every request of the source stops in every process: its intake and requests kernels leave the catalog and stop, its actions are refused, its context sections show `unavailable`, and the notebook page shows "… is stopped: KNOTS sends nothing to it". The stop is the same `connector_activations` row as the connector stop of section 15, so it also holds under `content`. One audit record `source.stopped`; no activity entry (BD-001). **Another person resumes it** (**Resume…**, `source.resumed`). As for connectors, alert on every `source.stopped` in the SIEM export and on the intake lag of the source, so a stop cannot blind detection unseen.

### The capability switch and its rollback

A capability's consumers read Gold only while its switch is `gold`. There is no page control yet: the switch is an API call with a signed-in session.

1. **The evidence:** a platform admin asks for an equivalence run of the PROD Gold version (`POST /api/v1/capabilities/<capability>/equivalence-runs` with `goldVersion` and a justification; 202). The worker computes every registered consumer's output both ways, today's code and Gold, on PROD data. The run passes only when at least one output was compared and none differed. Field names of differences are logged, never values.
2. **The switch:** **another** platform admin switches to `gold` naming that run (`POST /api/v1/capabilities/<capability>/switch` with `mode: gold`, `goldVersion`, `equivalenceRunId` and a justification). The database accepts a passing run as evidence only from another person within 24 hours. One audit record `capability.switched`.
3. **The rollback:** any platform admin switches to `legacy` with a justification, without a second person and without a run. The consumers go back to today's reads at their next read. Use it when a capability's Gold is wrong or stale; the Gold kernel keeps running, so the next switch to `gold` has fresh records again.

The equivalence runs are listed by `GET /api/v1/capabilities/<capability>/equivalence-runs`. The Gold notebook's own promotion has an `equivalence` check of exactly the candidate (its run names the version in TEST).

### `content`: the rollback for one release

`VIBESOAR_CONNECTOR_SOURCE=content` is today's break-glass rollback of the whole cut-over, kept for one release (ND17, until NB-090). With it:

- the products are read and acted on by the active connector definition versions in the database (section 15), with the bytes the golden wire log proves equal;
- no kernel runs: no Bronze, no Gold, and every Gold consumer reads as before, whatever its switch says;
- what was changed only as a notebook does not apply. For example, a promoted Act notebook version 2 is not used: the connector definition's action runs;
- the source and connector stops still hold (one row).

To roll back: set `VIBESOAR_CONNECTOR_SOURCE=content` for the API **and** every worker (in the stack's env file), recreate them (`docker compose … --profile full up -d --force-recreate api worker`), and check `/readyz` of both. Write the reason in the bank's change record. Go back to `notebooks` the same way once the cause is fixed. Never run the API and the workers with different values.

### Break-glass without the web app (`vs-notebooks`)

When nobody can sign in and a notebook must change now, on the host with the **database owner role**, with the audit checkpoint key available (as for `vs-connectors`, section 15):

```sh
uv run vs-notebooks stop --capability detection --source defender-endpoint --reason "INC-… isolations of the wrong machines"
uv run vs-notebooks activate --notebook detection/bronze-defender-xdr --version 1 --reason "v2 drops alerts; IdP down"
```

- `stop` is the source stop above. A person resumes it in the web app once sign-in works (never the break-glass actor).
- `activate` re-activates a version of a request notebook (Bronze intake, Bronze requests, Act) that was in PROD before, if its stored value still verifies and passes today's kinds and guardrails.
- Both write `connector.break_glass`, chain it into the audit trail at once and sign an audit checkpoint. Without the checkpoint key nothing changes (exit 2).
- There is no break-glass command for the capability switch. When the switch cannot be reached, roll back to `content` above. Afterwards: `uv run vs-audit verify`, a written justification in the change record, and the life cycle for the real fix.

### Before a release (`vs-notebooks check`)

```sh
uv run vs-notebooks check        # every PROD request notebook against the new code; recompiled from its commit or the shipped baseline
uv run vs-connectors check       # the connector definitions, still the base and the rollback (section 15)
```

Run both with the new release's code before the deploy. A notebook that would no longer compile, or no longer passes today's kinds and guardrails, fails the check (exit 1): fix it through the life cycle first.

### Upgrade step: notebooks in tier folders (FT-012)

From FT-012 on every notebook lives in its kind's folder inside its capability (`bronze/`, `silver/`, `gold/`, `decide/`, `act/`, `enrich/`; `capabilities/README.md`). An installation whose content repository was made before keeps working after the upgrade: PROD runs its versions (their commits are read as they are), and the sync keeps reading the flat layout until the move. Move it once, after the upgrade:

```sh
# first the sync: Platform › Capabilities, Sync (the API's syncNotebooks); then
docker compose -f infra/docker-compose.yml exec -T api vs-notebooks move-tiers
```

- **What it does:** one commit on the content branch that only renames the notebooks (the same blobs at the new paths), authored by the KNOTS release identity (`knots@<first VIBESOAR_FLOWS_AUTHOR_DOMAINS>`), never by a person, so nobody loses the four eyes over the next versions; one audit record `notebook.layout_moved` with the commit and the renames. Its line names `moved`, `headCommitSha` and `commitSha`.
- **No new version, no owner approval:** the notebook, its test, its compiled definition, its scenarios and the manifest hash the same. The next sync registers nothing and gives the flow kinds' `flows` rows their new path.
- **Refused** (exit 1, a JSON line with the reason): `unsynced_commits` while the sync has not read the content branch's head (sync, then run it again); `content_moved` when the branch moved during the move; `repository_unavailable`; `no_author_domain`.
- **Idempotent:** a second run moves nothing (`moved: 0`, no commit, no record).
- **After the move** a notebook at the flat path or in another kind's folder is refused (`folder_rules`). An editor draft opened before the move still submits: its changes follow git's exact renames onto the moved paths.
- **Backups from before the move:** `make homelab-restore` runs the move at its end; on another installation run it by hand after the restore. `scripts/demo_capabilities.py` moves `var/flows-repo` when it finds the flat layout.

### The content repository and the demo reset

The stack's API and worker read the content repository from the volume `content-repo` (a bare repository at `/var/lib/knots/content.git`), never from the host's `var/flows-repo`. The one-shot service `content-repo` clones `var/flows-repo` into the volume when it is empty, and fetches its `main` into it when asked:

```sh
KNOTS_CONTENT_FETCH=fast-forward docker compose -f infra/docker-compose.yml --profile full run --rm -T -e KNOTS_CONTENT_FETCH content-repo
```

`reset` replaces `main` (the demo reset does it after its commit: a new world). `fast-forward` refuses when `main` moved in the volume, for example by a draft's submit. `scripts/demo_reset.sh` and `make demo-capabilities` run it after every commit they make. A commit made by hand in `var/flows-repo` without it is not seen: the API answers `409 repository_unavailable`, a sync registers nothing, and the worker's tests and scenario runs end `files_unavailable`. `make dev` reads `var/flows-repo` itself and needs no push.

The reset's step `capabilities` (section 2.1) runs `scripts/demo_capabilities.py`. It commits `capabilities/` as it ships, by admin1, at a fixed date (the same files give the same commit SHA). It activates the shipped request notebooks and connector definitions as version 1. It then tests, deploys (admin1) and promotes (admin2) the moved normalise flows and the Decide and Enrich notebooks, which keep their legacy ids on a fresh database. Its step `finish` runs `--prod` once the worker runs with canaries on. That takes every Silver record notebook and every Gold notebook through the life cycle, and switches the five capabilities with a Gold consumer to `gold` through their equivalence runs. `make demo-capabilities` repeats the first form, `PROD=yes` the second. `CHANGES=yes` (after the reset, on the running stack) commits NB-051's two version 2 notebooks (`detection/bronze-defender-xdr`, `detection/act-defender-endpoint-endpoint-isolate`) and takes them through their gates: deploy by admin1, the read shadow, the owner approval by `sbrunner` (who must have signed in once, so KNOTS knows his team), promotion by admin2.

### Measurements

| What | Measured | Where |
| --- | --- | --- |
| 35 kernels (17 intake, 12 requests, 6 Gold) | 1,454 MiB PSS in all, at most 41.6 MiB PSS per kernel; idle CPU 0.77 % of one vCPU; no memory or descriptor growth in one hour | [kernel-measurements.md](notebooks/kernel-measurements.md) (NB-003, with ipykernel; the kernel host's own loop since NB-014 starts in about 30 ms with about 20 MiB RSS) |
| A tick | empty p95 0.11 ms; 500 items p95 4.3 ms (today's fetch of the same page 24 ms); 17 aligned intake ticks p95 21 ms, spread over the interval 4 ms | NB-003 |
| Cold start | p95 0.90 s (ipykernel); within the context section timeout | NB-003 |
| Gold after a Silver commit | `changes` at 50,000 stored records p95 25 ms; nine sources in one poll 169 ms; budget 250 ms p95 | ADR 0021 amendment ND11a, `tests/capability_data/test_gold_volume_latency.py` |
| Detection alert to incident with Gold | p95 2.8 to 3.3 s against 1.0 s on `legacy`, opened by the same poll, within the 5 s budget (accepted by the user, 2026-11-08) | NB-040 |

Repeat the kernel measurement on the bank's own hosts before production (`scripts/kernel_bench/`).

## Further reading

- Architecture decisions: [docs/adr/](adr/) (0001 stack, 0002 to 0009 deviations)
- Demo walkthrough: [docs/demo-script.md](demo-script.md)
- Threat model: [docs/threat-model.md](threat-model.md) (VS-040)
- Module READMEs: `packages/*/README.md`, `apps/api/src/vibesoar_api/*/README.md`, `apps/worker/src/vibesoar_worker/*/README.md`, `apps/web/README.md`, `infra/keycloak/README.md`

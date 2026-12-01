# Single entry point for both stacks. Requires uv, pnpm, docker and make on PATH.

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

PY_MEMBERS := apps/api apps/worker apps/mockworld \
	packages/contracts packages/db packages/policy packages/audit \
	packages/markdown packages/attachments packages/connector-sdk packages/connectors-mock packages/compliance \
	packages/knots-sdk packages/demo-stories packages/layers packages/layers-databricks packages/lint
LOCAL_DEV_ENV := $(wildcard .env.local-dev)
COMPOSE := docker compose -f infra/docker-compose.yml --env-file .env $(if $(LOCAL_DEV_ENV),--env-file .env.local-dev)
# make dev-mfa-off: the API process in make dev also gets the local-dev overrides.
API_DEV_ENV := $(if $(LOCAL_DEV_ENV),VIBESOAR_ENVIRONMENT=local $(shell cat .env.local-dev 2>/dev/null))
REPORTS := reports

.PHONY: help
help: ## List targets
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

.env:
	cp .env.example .env

.PHONY: setup
setup: .env ## Install all dependencies from the lockfiles
	uv sync --all-packages --locked
	pnpm install --frozen-lockfile
	@$(MAKE) --no-print-directory dev-secrets

# Demo only: local-dev-only random tokens for the mock connectors in the git-ignored dev
# secrets file (existing entries are kept). Containers get theirs from the compose
# service dev-secrets.
.PHONY: dev-secrets
dev-secrets: ## Add local-dev-only mock connector tokens to secrets/dev-secrets.json
	uv run vs-sim dev-secrets

.PHONY: setup-offline
setup-offline: .env ## Reinstall from local caches without network (NFR-01)
	uv sync --all-packages --locked --offline
	pnpm install --frozen-lockfile --offline

.PHONY: db-up
db-up: .env ## Start postgres and keycloak
	scripts/knots_move/check.sh
	$(COMPOSE) up -d --wait postgres keycloak

.PHONY: dev-mfa-off dev-mfa-on
dev-mfa-off: .env ## Local dev only: no TOTP code at login (Keycloak + API)
	scripts/dev_mfa.sh off
dev-mfa-on: .env ## Restore the TOTP code at login (default)
	scripts/dev_mfa.sh on

.PHONY: demo-login
demo-login: ## Local demo: every demo user with password, roles and current TOTP code (WATCH=1 refreshes, ONLY=rkeller,msteiner)
	@uv run python scripts/demo_login/demo_login.py $(if $(WATCH),--watch) $(if $(ONLY),--only $(ONLY))

.PHONY: db-down
db-down: ## Stop postgres and keycloak (data is kept)
	$(COMPOSE) down

# Per-process database logins (vs-db login-roles): only migrations and the seed run as the
# owner. Defaults match .env.example for an older .env without these variables.
DEV_DB_ENV = set -a; . ./.env; set +a; \
	export VIBESOAR_APP_DB_PASSWORD=$${VIBESOAR_APP_DB_PASSWORD:-local-dev-only}; \
	export VIBESOAR_WORKER_DB_PASSWORD=$${VIBESOAR_WORKER_DB_PASSWORD:-local-dev-only}; \
	export VIBESOAR_AUDIT_DB_PASSWORD=$${VIBESOAR_AUDIT_DB_PASSWORD:-local-dev-only}; \
	APP_DB=$${VIBESOAR_APP_DATABASE_URL:-postgresql://vibesoar_app:$${VIBESOAR_APP_DB_PASSWORD}@127.0.0.1:5432/vibesoar}; \
	WORKER_DB=$${VIBESOAR_WORKER_DATABASE_URL:-postgresql://vibesoar_worker:$${VIBESOAR_WORKER_DB_PASSWORD}@127.0.0.1:5432/vibesoar}; \
	AUDIT_DB=$${VIBESOAR_AUDIT_DATABASE_URL:-postgresql://vibesoar_audit:$${VIBESOAR_AUDIT_DB_PASSWORD}@127.0.0.1:5432/vibesoar}

# The live demo reset (LV-020): history seeded, every story planted into the mock world and
# ingested by the worker, var/live-plan.json for the operators. Knobs: CONFIRM=yes,
# FROM=<step> or ONLY=<step>, OPERATORS=none|wait, OPERATOR_COMMAND="...",
# BACKGROUND=live|off, STACK=compose|host, DEMO_COMPOSE_OVERLAY, COMPOSE_PROJECT_NAME
# (docs/runbook.md, "Demo reset").
# LV-022: the Playwright operators create the operator items inside the reset (one
# OPERATOR_COMMAND per item, so they get their planned numbers) and demo-play works every
# story to its stage at the end. PLAY=no turns both off (the items wait for operators);
# OPERATORS=wait leaves the turns to a process watching the plan.
OPERATORS_PW := pnpm --filter @vibesoar/e2e exec playwright test -c operators/playwright.config.ts --reporter=line
OPERATOR_TURN := $(OPERATORS_PW) turn.op.ts
.PHONY: demo-reset
demo-reset: .env ## Local dev only: delete the demo database and build the live demo again (asks first)
	@if [ "$(PLAY)" != no ]; then pnpm --filter @vibesoar/e2e exec playwright install chromium >/dev/null; fi
	$(if $(filter no,$(PLAY)),PLAY=no,$(if $(filter wait,$(OPERATORS)),,OPERATOR_COMMAND="$${OPERATOR_COMMAND:-$(OPERATOR_TURN)}") PLAY_COMMAND="$(OPERATORS_PW) play.op.ts") \
	scripts/demo_reset.sh $(if $(filter yes,$(CONFIRM)),--yes) $(if $(FROM),--from $(FROM)) $(if $(ONLY),--only $(ONLY))

# The Playwright operators (LV-022) work the remaining steps of every story and extra of
# var/live-plan.json in the UI, then the shift handovers; var/demo-play-report.json.
# E2E_WEB_URL and E2E_API_URL name the stack (default: the compose stack, :4173 and :8000).
.PHONY: demo-play
demo-play: ## Live demo operators (LV-022): work every story and extra of the plan to its stage
	pnpm --filter @vibesoar/e2e exec playwright install chromium >/dev/null
	$(OPERATORS_PW) play.op.ts

# The breach demo (AN-015, docs/demo-script.md add-on K): the breach rules (rbac demo
# version 3) after C14 and their own shadow window, sbrunner's owner approval and admin2's
# promotion in the web app, then the live breach stories (scripts/demo_config.py
# --breach-stories). Repeatable; waits at most 75 minutes for a shadow window.
.PHONY: demo-breaches
demo-breaches: ## Live demo: the breach rules into PROD (after C14), then the breach stories (AN-015)
	pnpm --filter @vibesoar/e2e exec playwright install chromium >/dev/null
	$(OPERATORS_PW) breaches.op.ts

# The showcase of docs/demo-script.md: a defender-xdr change broken, refused at the gate,
# fixed, shadow-tested, promoted by admin2 and checked by the promotion canary (LV-022).
# STEP=broken|fix only stages that prepared commit by admin1 in the flow repository and
# prints the next steps, for playing add-on D by hand (docs/customer-demos.md).
.PHONY: demo-showcase
demo-showcase: ## Live demo: "change a flow in PROD, tested end to end", played in the UI (STEP=broken|fix: stage a commit only)
ifeq ($(STEP),)
	pnpm --filter @vibesoar/e2e exec playwright install chromium >/dev/null
	$(OPERATORS_PW) showcase.op.ts
else
	SHOWCASE_STEP=$(STEP) $(OPERATORS_PW) stage.op.ts
endif

# The README's demo video (OS-013, OS-015, README "Demo video"): a fresh demo reset, the
# narration from the pinned voice (scripts/demo_video/voice.py fetches it into the git-ignored
# var/cache/demo-voice, the only download, never in make check or CI), then the operator
# records the take on that world and scripts/demo_video builds the narrated WebM and its
# silent GIF preview into docs/media/. Only on an isolated stack (e2e/stack/README.md), never on
# the developer's: without DEMO_COMPOSE_OVERLAY both targets refuse.
.PHONY: demo-video demo-video-record
demo-video: .env ## Isolated stack only: reset the demo, record docs/media/knots-demo.webm and its GIF preview (CONFIRM=yes)
	@if [ -z "$${DEMO_COMPOSE_OVERLAY:-}" ]; then echo "demo-video: only on an isolated stack, set DEMO_COMPOSE_OVERLAY (e2e/stack/README.md)" >&2; exit 2; fi
	@if [ "$(CONFIRM)" != yes ]; then echo "demo-video: it resets the demo first, pass CONFIRM=yes" >&2; exit 2; fi
	$(MAKE) --no-print-directory demo-reset CONFIRM=yes
	$(MAKE) --no-print-directory demo-video-record
demo-video-record: ## Isolated stack only: record the demo video on a freshly reset world and build both files
	@if [ -z "$${DEMO_COMPOSE_OVERLAY:-}" ]; then echo "demo-video-record: only on an isolated stack, set DEMO_COMPOSE_OVERLAY (e2e/stack/README.md)" >&2; exit 2; fi
	uv run python scripts/demo_video/voice.py fetch
	uv run python scripts/demo_video/narrate.py
	pnpm --filter @vibesoar/e2e exec playwright install chromium >/dev/null
	$(OPERATORS_PW) video/demo-video.op.ts
	uv run python scripts/demo_video/knots_video.py

.PHONY: db-roles
db-roles: .env ## Create or update the app, worker (system writer) and audit login roles (after migrate)
	@$(DEV_DB_ENV); uv run vs-db login-roles

.PHONY: dev
dev: db-up ## Run mock world (:8010), api (:8000), worker (:8001), writers, reconciler and web (:5173)
	uv run vs-db migrate
	@$(MAKE) --no-print-directory db-roles
	@$(MAKE) --no-print-directory dev-secrets
	uv run vs-mockworld dev-secrets
	@trap 'kill 0' EXIT; $(DEV_DB_ENV); \
	export VIBESOAR_DEMO_CONNECTORS=$${VIBESOAR_DEMO_CONNECTORS:-http}; \
	export VIBESOAR_MOCK_WORLD_URL=$${VIBESOAR_MOCK_WORLD_URL:-http://127.0.0.1:8010}; \
	export VIBESOAR_FLOWS_REPOSITORY=$${VIBESOAR_FLOWS_REPOSITORY:-$(CURDIR)/var/flows-repo}; \
	export VIBESOAR_SIGNALS_SIMULATOR=$${VIBESOAR_SIGNALS_SIMULATOR:-live}; \
	uv run vs-mockworld serve & \
	VIBESOAR_DATABASE_URL=$$APP_DB $(API_DEV_ENV) VIBESOAR_API_RELOAD=true uv run python -m vibesoar_api & \
	VIBESOAR_DATABASE_URL=$$WORKER_DB uv run python -m vibesoar_worker & \
	VIBESOAR_DATABASE_URL=$$APP_DB uv run python -m vibesoar_api.activity & \
	VIBESOAR_DATABASE_URL=$$APP_DB uv run python -m vibesoar_api.identity & \
	VIBESOAR_DATABASE_URL=$$AUDIT_DB uv run vs-audit append --follow & \
	VITE_API_MOCKS=false pnpm --filter @vibesoar/web dev & \
	wait

.PHONY: build
build: ## Build the web app
	pnpm --filter @vibesoar/web build

.PHONY: typecheck py-typecheck ts-typecheck
typecheck: py-typecheck ts-typecheck ## mypy (strict) and tsc
py-typecheck: ## mypy (strict) on every Python member and the infra and script tests
	@for m in $(PY_MEMBERS); do echo "mypy $$m"; uv run mypy $$m/src $$m/tests; done
	@echo "mypy infra/lakehouse/databricks"
	@MYPYPATH=infra/lakehouse/databricks/jobs uv run mypy infra/lakehouse/databricks/tests
	@echo "mypy infra/keycloak/themes/tests"
	@uv run mypy infra/keycloak/themes/tests
	@echo "mypy infra/editor"
	@MYPYPATH=infra/editor uv run mypy infra/editor/knots_editor infra/editor/tests infra/editor/editor_inputs.py
	@echo "mypy infra/editor/claude, infra/editor/egress (NB-075)"
	@MYPYPATH=infra/editor/claude uv run mypy infra/editor/claude/knots_claude infra/editor/claude/tests
	@MYPYPATH=infra/editor/egress uv run mypy infra/editor/egress/egress_proxy.py infra/editor/egress/tests
	@echo "mypy infra/openbao (FT-060)"
	@MYPYPATH=infra/openbao uv run mypy infra/openbao/openbao_bootstrap.py infra/openbao/tests
	@echo "mypy scripts/security (AN-076: the Semgrep pack fetcher, outside the API package)"
	@uv run mypy scripts/security/fetch_semgrep_packs.py
	@echo "mypy scripts/release (OS-006: the public export's tests)"
	@uv run mypy scripts/release/tests
	@echo "mypy scripts/demo_login (AN-124)"
	@uv run mypy scripts/demo_login
	@echo "mypy scripts/check_licenses.py (ADR 0026)"
	@uv run mypy scripts/check_licenses.py scripts/licenses/tests
	@echo "mypy scripts/demo_capabilities (NB-051)"
	@uv run mypy scripts/demo_capabilities/tests scripts/demo_capabilities/detection/tests
	@echo "mypy scripts/orchestration (OS-004: the merge queue's tests)"
	@uv run mypy scripts/orchestration/union_conflicts.py scripts/orchestration/tests
	@echo "mypy scripts/demo_video (OS-013, OS-015: the demo video's narration and build steps)"
	@MYPYPATH=scripts/demo_video uv run mypy scripts/demo_video/knots_video.py scripts/demo_video/narrate.py scripts/demo_video/phonemes.py scripts/demo_video/voice.py scripts/demo_video/tests
	@echo "mypy scripts/knots_move (OS-014: the move's tests)"
	@uv run mypy scripts/knots_move/tests
ts-typecheck: ## tsc (strict) on the web app, contracts-ts and e2e
	pnpm typecheck

.PHONY: lint py-lint ts-lint lint-bans repo-lint
LINT_STEPS := py-lint ts-lint lint-bans repo-lint
lint: ## ruff, eslint, prettier, the type-ignore ban and the VL rules; every step runs, then it fails
	@failed=""; for step in $(LINT_STEPS); do \
		$(MAKE) --no-print-directory $$step || failed="$$failed $$step"; done; \
	if [ -n "$$failed" ]; then echo "make lint: failed:$$failed"; exit 1; fi
py-lint:
	uv run ruff check .
	uv run ruff format --check .
ts-lint: ## ESLint grouped by rule (packages/lint/eslint/run.mjs), then prettier
	pnpm exec node packages/lint/eslint/run.mjs
	pnpm exec prettier --check .
lint-bans:
	@if grep -rnE '# *type: *ignore|@ts-(ignore|nocheck)' apps packages e2e scripts \
		--include='*.py' --include='*.ts' --include='*.tsx' --exclude-dir=node_modules; then \
		echo "type-ignore comments are not allowed"; exit 1; fi
	@if grep -rnE '(^|[^`A-Za-z0-9_])($(POLICY_TABLE_ALIASES))([^`A-Za-z0-9_]|$$)' \
		packages/policy/src --include='*.py' \
		| grep -vE '^packages/policy/src/vibesoar_policy/__init__\.py:' \
		| grep -vE '^[^:]+:[0-9]+:($(POLICY_TABLE_ALIASES)) = BASELINE\.[a-z_]+$$'; then \
		echo "policy decisions read active_policy(), never the BASELINE aliases (CF-010)"; exit 1; fi
repo-lint: ## VL-1, VL-4, VL-5, VL-7, VL-8, VL-10 on the Python files and VL-11 (no private site value) on every published file, one block (ESLint: VL-1, -2, -3, -6, -10)
	uv run vs-repo-lint all

# The rule tables' module names, aliases of vibesoar_policy.baseline.BASELINE (CF-010). The
# policy's decision code reads active_policy(); only the alias lines and the package's
# re-exports (__init__.py) may name them. Names inside double backticks are prose.
POLICY_TABLE_NAMES := RULES TYPE_READ_RULES ROLE_MAX_RISK PORTAL_TYPES ACTION_REQUIREMENTS \
	BLAST_RADIUS_STEP REQUEST_REQUIREMENTS ROUTED_REQUIREMENTS ACCESS_SESSION_REQUIREMENT \
	RECLASSIFY_DOWNGRADE_REQUIREMENT PLATFORM_REQUIREMENT ROLE_ORDER STEP_UP_ROLES MAX_DURATION \
	CONFLICT_MATRIX STANDING_ROLES_MAX_UNCONFIRMED OPEN_INCIDENT_STATES AUTO_APPROVE_PRIORITIES \
	DEFAULT_AUTO_APPROVE_ROLES ROLES_WITH_NEED_TO_KNOW
POLICY_TABLE_ALIASES := $(subst $() ,|,$(strip $(POLICY_TABLE_NAMES)))

.PHONY: e2e
e2e: ## Playwright demo suite (VS-042) against the running stack: docker-up and seed demo first
	pnpm --filter @vibesoar/e2e exec playwright install chromium
	pnpm --filter @vibesoar/e2e e2e

.PHONY: format
format: ## Apply ruff and prettier formatting
	uv run ruff format .
	uv run ruff check --fix .
	pnpm exec prettier --write .

.PHONY: test py-test ts-test
test: py-test ts-test ## pytest and vitest
# BD-008: pytest-xdist workers, then the tests marked serial (wall-clock budgets) alone in
# one process, under the lock of py-bench: one such step at a time on this machine. The
# default leaves room for other agents and the merge queue on a shared machine and
# Postgres server (max_connections 100); PYTEST_WORKERS=0 runs step one in a single
# process as well. --dist load keeps the collection order roughly, as the serial run
# does: some suites must run within minutes of their import (a step-up time).
PYTEST_WORKERS ?= 8
py-test: ## pytest on PYTEST_WORKERS workers (default 8), then the serial tests alone
	uv run pytest -n $(PYTEST_WORKERS) --dist load -m 'not benchmark and not serial'
	flock "$${TMPDIR:-/tmp}/vibesoar-bench.lock" uv run pytest -p no:xdist -m 'serial and not benchmark'
.PHONY: py-bench
py-bench: ## Wall-clock benchmarks: a fresh process, one at a time on this machine (BD-003)
	flock "$${TMPDIR:-/tmp}/vibesoar-bench.lock" uv run pytest -m benchmark
ts-test:
	pnpm test

# Flow notebooks (KN-014, ADR 0011): every flow's test in the flow sandbox, line coverage of
# every code cell, no coverage exclusions; the gate is a passing test at 100 %. The test
# files are type-checked one by one (each folder has its own test_flow.py).
.PHONY: flows-test flow-test
flows-test: ## Every flow's test with the 100 % coverage gate (also in check and CI flows:test)
	@for f in flows/*/test_flow.py; do uv run mypy --no-error-summary "$$f"; done
	uv run python -m vibesoar_worker.flows test --root flows
flow-test: ## One flow's test with coverage: make flow-test NAME=<flow>
	@test -n "$(NAME)" || { echo "usage: make flow-test NAME=<flow>"; exit 2; }
	uv run python -m vibesoar_worker.flows test --root flows $(NAME)

# Scenario tests (LV-012, ADR 0015 level 2): every scenario of every flow and automation rule
# in the working tree (flows/*/scenarios/, flows/automations/*/scenarios/), each with a fresh
# copy of the in-process mock world and a scratch database of its own on the server of
# VIBESOAR_TEST_DATABASE_URL (else VIBESOAR_SCENARIOS_SERVER_URL); about a minute. Also in
# check and CI flows:scenarios.
.PHONY: flows-scenarios
flows-scenarios: ## Every flow's and automation rule's scenario tests (environment CI)
	uv run python -m vibesoar_worker.flows.scenarios run --root .

# Authoring container for flows (KN-031): JupyterLab with the SDK, the template flow and
# synthetic sample batches; local only (127.0.0.1, token), not in the compose profile
# "full". Offline once the wheelhouse vendor/notebook-wheels is filled (infra/notebooks).
.PHONY: notebooks notebooks-down
notebooks: ## JupyterLab for writing flows (127.0.0.1, token); prints the URL
	infra/notebooks/run.sh up
notebooks-down: ## Stop the authoring container
	infra/notebooks/run.sh down

# Capabilities demo (NB-060, ADR 0021 section 9 step 5): capabilities/ committed to the demo
# content repository (git-ignored var/flows-repo) by admin1 and fetched into the stack's
# content repository, the request notebooks and connector definitions version 1 in PROD,
# the notebooks the live stories run on tested, deployed by admin1, promoted by admin2 and
# enabled. Step "capabilities" of scripts/demo_reset.sh. On the running stack: PROD=yes the
# Silver record and Gold notebooks to PROD and the switches to gold (the reset's finish),
# CHANGES=yes NB-051's two versions 2 (scripts/demo_capabilities/). DEMO_CONTENT_PUSH (the
# command that fetches var/flows-repo into the stack's content repository; default: this
# Makefile's compose stack) as in scripts/demo_reset.sh.
FLOWS_DEMO_REPO ?= var/flows-repo
DEMO_CONTENT_PUSH ?= $(COMPOSE) --profile full run --rm -T -e KNOTS_CONTENT_FETCH content-repo
.PHONY: demo-capabilities demo-flows demo-connectors
demo-capabilities: .env ## Local dev only: capabilities/ in the content repository, every notebook in PROD (PROD=yes, CHANGES=yes)
	DEMO_CONTENT_PUSH="$(DEMO_CONTENT_PUSH)" VIBESOAR_DEMO_CONNECTORS=mock uv run python scripts/demo_capabilities.py \
		--repository $(FLOWS_DEMO_REPO) $(if $(filter yes,$(PROD)),--prod) $(if $(filter yes,$(CHANGES)),--changes)
# The flows and connectors demos became the capabilities demo (NB-060).
demo-flows demo-connectors: demo-capabilities ## Aliases of demo-capabilities (NB-060)

# Access rules demo (CF-023, ADR 0017): config/rbac/ (the shipped baseline and the bank's
# access suite) committed to the demo flows repository by admin1, the baseline as RBAC
# version 1 in PROD, the demo change version 2 (C14, HR need-to-know for Insider Risk) in
# TEST with its justification (BD-001: no work item) and its shadow evaluation.
# The owner approval (sbrunner) and the promotion (admin2) happen live. Step "config" of
# scripts/demo_reset.sh, after "flows".
.PHONY: demo-config
demo-config: .env ## Local dev only: config/rbac in the flows repository, RBAC v1 in PROD, v2 in TEST
	uv run python scripts/demo_config.py --repository $(FLOWS_DEMO_REPO)

# Configuration suites (CF-011, ADR 0017): the shipped RBAC baseline compiles to exactly
# the golden snapshot, the guardrail sweep passes on it (every reachable role set x action
# x synthetic resource, a few seconds), and the access suites run: the examples of
# packages/policy/tests/config_suites on the baseline and, once the content exists,
# config/rbac compiled with its own config/rbac/tests. Reports name paths, invariant ids
# and case ids only. Also in check and in CI (policy:config-equivalence).
CONFIG_GOLDEN := packages/policy/tests/golden/policy-2026-11.json
.PHONY: config-test
config-test: ## RBAC baseline equals the golden snapshot, guardrail sweep, access suites (also in check)
	uv run python -m vibesoar_policy.config check --golden $(CONFIG_GOLDEN) \
		--suites packages/policy/tests/config_suites $(if $(wildcard config/rbac/roles.yaml),--domain config/rbac)

# Connector tests (CN-022, ADR 0018 section 5): for every definition in the working tree
# (connectors/<id>/), the replay tests (every request rendered with the kinds' example
# params and answered from fixtures/ or the in-process mock world, every mapping applied)
# and the generated checks in a fresh TEST tenant of the in-process mock world (read
# purity, target confinement, idempotency, error mapping) plus its scenarios/*.yaml, as
# the sync and the deploy to TEST run them. Reports name test ids, expectation ids and
# field names only. Also in check. One or more: make connectors-test CONNECTOR_IDS="<id> ..."
.PHONY: connectors-test
connectors-test: ## Replay tests, generated checks and scenarios of every connector definition
	uv run python -m vibesoar_worker.connectors.scenarios run --root connectors $(CONNECTOR_IDS)

# Notebook tests (NB-016, ADR 0021, docs/history/notebooks/NOTEBOOKS_BACKLOG.md section 5): every notebook in the
# working tree (capabilities/<capability>/) with the checks of its kind: its test
# tests/test_<stem>.py in the flow sandbox at 100 % line coverage of every code cell (no
# coverage exclusions); for Bronze, requests and Act notebooks the replay from fixtures/,
# the TEST pipeline and the generated checks and scenarios in a fresh TEST tenant of the
# in-process mock world; for Silver, Gold, Decide and Enrich their flow scenarios on scratch
# databases of VIBESOAR_TEST_DATABASE_URL. An empty capabilities/ passes ("0 notebooks").
# Also in check and CI notebooks:test. One or more: make notebooks-test NOTEBOOK_IDS="<id> ..."
# One notebook with its test type-checked: make notebook-test NAME=<capability>/<stem>.
.PHONY: notebooks-test notebook-test
notebooks-test: ## Every notebook's test, replays, TEST pipeline and scenarios by kind
	@for f in $(wildcard capabilities/*/tests/test_*.py); do uv run mypy --no-error-summary "$$f"; done
	uv run python -m vibesoar_worker.notebooks test --root capabilities $(NOTEBOOK_IDS)
notebook-test: ## One notebook's checks by kind: make notebook-test NAME=<capability>/<stem>
	@case "$(NAME)" in */?*) ;; *) echo "usage: make notebook-test NAME=<capability>/<stem>"; exit 2 ;; esac
	@test="capabilities/$(firstword $(subst /, ,$(NAME)))/tests/test_$(subst -,_,$(lastword $(subst /, ,$(NAME)))).py"; \
		if [ -f "$$test" ]; then uv run mypy --no-error-summary "$$test"; fi
	uv run python -m vibesoar_worker.notebooks test --root capabilities $(NAME)

.PHONY: check
check: typecheck lint test py-bench config-test flows-test flows-scenarios connectors-test notebooks-test homelab-test ## Everything the definition of done requires

.PHONY: audit py-audit ts-audit
audit: py-audit ts-audit ## Dependency advisories (needs network)
py-audit:
	@mkdir -p $(REPORTS)
	uv export --all-packages --locked --no-hashes --no-emit-workspace --format requirements.txt \
		> $(REPORTS)/requirements.txt
	uv run pip-audit --strict --requirement $(REPORTS)/requirements.txt
ts-audit:
	pnpm audit --audit-level high

.PHONY: sbom py-sbom ts-sbom editor-sbom
sbom: py-sbom ts-sbom editor-sbom ## CycloneDX SBOMs for both ecosystems and the editor image into reports/
py-sbom:
	@mkdir -p $(REPORTS)
	uv run cyclonedx-py environment --output-format JSON --output-file $(REPORTS)/sbom-python.cdx.json .venv
ts-sbom:
	@mkdir -p $(REPORTS)
	pnpm sbom --sbom-format cyclonedx > $(REPORTS)/sbom-node.cdx.json
# NB-073: the editor image's pinned inputs (infra/editor/inputs.toml, requirements.txt).
# infra/editor/build.sh writes the same document with the workspace wheels' hashes.
editor-sbom:
	@mkdir -p $(REPORTS)
	python3 -I infra/editor/editor_inputs.py sbom $(REPORTS)/sbom-editor.cdx.json
	python3 -I infra/editor/egress/egress_proxy.py sbom $(REPORTS)/sbom-editor-egress.cdx.json
# ADR 0026 I4: one CycloneDX SBOM per third-party image of licenses-allowlist.toml [images],
# a scan of the pinned digest (linux/amd64) by syft, pinned exactly; the vendors' own
# attestations are SPDX (postgres) or provenance only (keycloak, openbao). Reads the images
# from their registries (network, never at run time of the stack); the CI job sbom:images
# installs the pinned syft. Never part of `make sbom`, which works offline.
.PHONY: images-sbom
SYFT ?= syft
SYFT_VERSION := 1.55.0
images-sbom: ## CycloneDX SBOM of every listed third-party image into reports/ (syft 1.55.0, network)
	@command -v $(SYFT) > /dev/null || { echo "images-sbom needs syft $(SYFT_VERSION) (SYFT=<path>)"; exit 1; }
	@SYFT_CHECK_FOR_APP_UPDATE=false $(SYFT) version | grep -Eq '^Version: +$(SYFT_VERSION)$$' || \
		{ echo "images-sbom needs syft $(SYFT_VERSION), found another version"; exit 1; }
	@mkdir -p $(REPORTS)
	python3 -I scripts/check_licenses.py --images
	python3 -I scripts/check_licenses.py --list-images | while read -r name ref; do \
		echo "sbom $$name: $$ref"; \
		SYFT_CHECK_FOR_APP_UPDATE=false $(SYFT) scan "registry:$$ref" --platform linux/amd64 \
			--quiet -o "cyclonedx-json=$(REPORTS)/sbom-image-$$name.cdx.json"; \
	done

.PHONY: security sast secrets semgrep-packs dependency-review zap-gate
# Security scanning (VS-040). CI runs the pinned images (.gitlab-ci.yml); locally the
# targets use semgrep and gitleaks from PATH and print SKIPPED when a tool is missing.
SCANNERS := apps/api/src/vibesoar_api/security/scanners
SEMGREP_FETCH := scripts/security/fetch_semgrep_packs.py
SEMGREP_PACKS := vendor/semgrep
SEMGREP_CONFIGS := --config $(SEMGREP_PACKS)/python.yml --config $(SEMGREP_PACKS)/typescript.yml \
	--config $(SEMGREP_PACKS)/react.yml --config $(SCANNERS)/semgrep.yml \
	--exclude-rule vendor.semgrep.typescript.react.security.audit.react-dangerouslysetinnerhtml.react-dangerouslysetinnerhtml
SEMGREP_EXCLUDES := --exclude node_modules --exclude .venv --exclude vendor --exclude reports \
	--exclude .worktrees --exclude dist --exclude tests --exclude '*.test.ts' --exclude '*.test.tsx'
GITLEAKS_CONFIG := $(SCANNERS)/gitleaks.toml
GITLEAKS_IGNORE := $(SCANNERS)/gitleaks-ignore
BASE ?= origin/main
security: sast secrets ## SAST and secret scan (each skips when its tool is not installed)
semgrep-packs: ## Fetch the Semgrep registry packs into vendor/semgrep and verify their hashes
	python3 $(SEMGREP_FETCH) $(SEMGREP_PACKS)
sast: ## Semgrep, Python and TypeScript rules (skips without semgrep; CI always runs it)
	@if ! command -v semgrep > /dev/null; then \
		echo "SKIPPED sast: semgrep is not installed (the CI job sast:semgrep runs it)"; exit 0; fi; \
	mkdir -p $(REPORTS); \
	python3 $(SEMGREP_FETCH) $(SEMGREP_PACKS); \
	semgrep scan --metrics=off --disable-version-check --error $(SEMGREP_CONFIGS) $(SEMGREP_EXCLUDES) \
		--sarif-output=$(REPORTS)/semgrep.sarif
secrets: ## gitleaks over the whole git history (skips without gitleaks; CI always runs it)
	@if ! command -v gitleaks > /dev/null; then \
		echo "SKIPPED secrets: gitleaks is not installed (the CI job secrets:gitleaks runs it)"; exit 0; fi; \
	mkdir -p $(REPORTS); \
	gitleaks git --config $(GITLEAKS_CONFIG) --gitleaks-ignore-path $(GITLEAKS_IGNORE) --redact \
		--no-banner --report-format sarif --report-path $(REPORTS)/gitleaks.sarif .
zap-gate: ## Gate a ZAP JSON report: make zap-gate REPORT=reports/zap-api.json
	uv run python -m vibesoar_api.security.zapgate $(REPORT) $(SCANNERS)/zap-exceptions.toml
dependency-review: ## Dependency changes against BASE (default origin/main) into reports/
	@mkdir -p $(REPORTS)
	@{ echo "Dependency review: $(BASE)...HEAD"; \
	   git diff --stat $(BASE)...HEAD -- uv.lock pnpm-lock.yaml ':(glob)**/pyproject.toml' \
		':(glob)**/package.json' pyproject.toml package.json; \
	   git diff --unified=0 $(BASE)...HEAD -- ':(glob)**/pyproject.toml' ':(glob)**/package.json' \
		pyproject.toml package.json; \
	   git diff --unified=0 $(BASE)...HEAD -- uv.lock | grep -E '^[-+](name|version) = ' || true; \
	} > $(REPORTS)/dependency-review.txt
	@cat $(REPORTS)/dependency-review.txt

.PHONY: licenses py-licenses-report ts-licenses-report
licenses: py-licenses-report ts-licenses-report ## Check every dependency against licenses-allowlist.toml
	python3 scripts/check_licenses.py $(REPORTS)/licenses-python.json $(REPORTS)/licenses-node.json
py-licenses-report:
	@mkdir -p $(REPORTS)
	uv run pip-licenses --format=json > $(REPORTS)/licenses-python.json
ts-licenses-report:
	@mkdir -p $(REPORTS)
	pnpm licenses list --json -r > $(REPORTS)/licenses-node.json

.PHONY: wheelhouse
wheelhouse: ## Download all Python wheels to vendor/wheels for air-gapped installs
	@mkdir -p vendor/wheels $(REPORTS)
	uv export --all-packages --locked --no-emit-workspace --format requirements.txt \
		> $(REPORTS)/requirements.txt
	uv run --with pip pip download --only-binary=:all: --dest vendor/wheels \
		--requirement $(REPORTS)/requirements.txt
	# The build backend of the workspace members, needed to install them offline.
	uv run --with pip pip download --only-binary=:all: --dest vendor/wheels hatchling==1.32.4

.PHONY: docker-build
docker-build: .env ## Build the backend and web images
	$(COMPOSE) --profile full build

.PHONY: docker-up
docker-up: .env ## Run the whole stack in containers
	scripts/knots_move/check.sh
	$(COMPOSE) --profile full up -d --wait

.PHONY: docker-down
docker-down: ## Stop the container stack
	$(COMPOSE) --profile full down

# The homelab deployment (LV-050, docs/homelab.md): the demo on one Linux host behind Caddy
# with TLS, reached from the home network. Everything reads infra/homelab/.env.homelab
# (HOMELAB_ENV=<file> for another one). Order on a new host:
#   make homelab-init homelab-build homelab-up homelab-reset CONFIRM=yes
HOMELAB_ENV ?= infra/homelab/.env.homelab
HOMELAB := KNOTS_ENV_FILE=$(HOMELAB_ENV)
HOMELAB_VARS = set -a; . ./$(HOMELAB_ENV); set +a
# The owner's own values (OS-002, docs/homelab.md section 15) come from the untracked site
# file (SITE_ENV=<file> for another one), never from a tracked file. No site file: no
# default. A key the file lacks stops make with its name. An explicit value always wins,
# an empty one too: make homelab-smoke SMOKE_VIA= smokes Caddy directly.
SITE_ENV ?= infra/site/site.env
site_value = $(shell python3 -I scripts/homelab/site_file.py --file $(SITE_ENV) get --optional $(1))$(if $(filter-out 0,$(.SHELLSTATUS)),$(error $(SITE_ENV): $(1) refused, see the line above))
HOMELAB_SMOKE_VIA = $(if $(filter undefined,$(origin SMOKE_VIA)),$(call site_value,KNOTS_SITE_PROXY),$(SMOKE_VIA))
.PHONY: homelab-init homelab-build homelab-up homelab-down homelab-reset homelab-status \
	homelab-backup homelab-restore homelab-export-images homelab-import-images homelab-ca \
	homelab-mfa-off homelab-mfa-on homelab-smoke homelab-check-secrets homelab-test \
	homelab-snapshot homelab-demo-ready homelab-demo-breaches
homelab-init: ## Homelab: generate infra/homelab/.env.homelab, its secrets and the demo passwords
	python3 -I scripts/homelab/init.py --env $(HOMELAB_ENV)
homelab-build: ## Homelab: build the two images, pull PostgreSQL, Keycloak and Caddy
	$(HOMELAB) scripts/homelab/build.sh
homelab-up: ## Homelab: start the stack behind Caddy (https://KNOTS_HOSTNAME)
	$(HOMELAB) scripts/homelab/up.sh
homelab-down: ## Homelab: stop it (data kept; PURGE=yes deletes volumes and images)
	$(HOMELAB) PURGE=$(PURGE) scripts/homelab/down.sh
homelab-reset: ## Homelab: the live demo reset with the operators (asks first; CONFIRM=yes, FROM=, ONLY=, PLAY=no)
	@if [ "$(PLAY)" != no ]; then pnpm --filter @vibesoar/e2e exec playwright install chromium >/dev/null; fi
	$(HOMELAB) $(if $(filter no,$(PLAY)),PLAY=no,OPERATOR_COMMAND="$${OPERATOR_COMMAND:-$(OPERATOR_TURN)}" PLAY_COMMAND="$(OPERATORS_PW) play.op.ts") \
	scripts/homelab/reset.sh $(if $(filter yes,$(CONFIRM)),--yes) $(if $(FROM),--from $(FROM)) $(if $(ONLY),--only $(ONLY))
homelab-status: ## Homelab: requirements (Landlock), containers, published ports, TLS, secrets
	$(HOMELAB) scripts/homelab/status.sh
homelab-check-secrets: ## Homelab: no local-dev-only secret in its configuration or containers
	$(HOMELAB) scripts/homelab/check-secrets.sh
homelab-backup: ## Homelab: pg_dump, volumes, flows repository into var/homelab/backups/ (BACKUP=dir)
	$(HOMELAB) BACKUP=$(BACKUP) scripts/homelab/backup.sh
homelab-restore: ## Homelab: restore BACKUP=<dir>, plant the mock world again, vs-audit verify (asks; CONFIRM=yes, REPLANT=, GAP=, SECRETS=)
	$(HOMELAB) BACKUP=$(BACKUP) CONFIRM=$(CONFIRM) REPLANT=$(REPLANT) GAP=$(GAP) SECRETS=$(SECRETS) \
	scripts/homelab/restore.sh
homelab-snapshot: ## Homelab: after a good reset, a verified backup into var/homelab/snapshots/demo-ready (SNAPSHOT=name)
	$(HOMELAB) SNAPSHOT=$(SNAPSHOT) scripts/homelab/snapshot.sh
homelab-demo-ready: ## Homelab: before a demo, the snapshot back: restore, mock world, status, smoke, "ready" (asks; CONFIRM=yes)
	$(HOMELAB) SNAPSHOT=$(SNAPSHOT) CONFIRM=$(CONFIRM) HOMELAB_ENV=$(HOMELAB_ENV) MAKE="$(MAKE)" \
	scripts/homelab/demo-ready.sh
homelab-demo-breaches: ## Homelab: make demo-breaches through the reset tunnel (the breach rules after C14 and their window, then the breach stories)
	$(HOMELAB) MAKE="$(MAKE)" scripts/homelab/demo-breaches.sh
homelab-export-images: ## Homelab: docker save every image into var/homelab/ (FILE=...)
	$(HOMELAB) scripts/homelab/images.sh export $(FILE)
homelab-import-images: ## Homelab: docker load FILE=<archive of homelab-export-images>
	$(HOMELAB) scripts/homelab/images.sh import $(FILE)
homelab-ca: ## Homelab: export Caddy's root certificate and show how to trust it
	$(HOMELAB) scripts/homelab/ca.sh export
homelab-mfa-off: ## Homelab, demo only: no one-time code at sign-in
	$(HOMELAB) scripts/homelab/mfa.sh off
homelab-mfa-on: ## Homelab: one-time codes at sign-in again (default)
	$(HOMELAB) scripts/homelab/mfa.sh on
homelab-smoke: ## Homelab: Chromium signs in through Caddy, opens SEC-INC-48240, signs out (SMOKE_VIA=<proxy address>, default the site file's KNOTS_SITE_PROXY)
	pnpm --filter @vibesoar/e2e exec playwright install chromium >/dev/null
	@$(HOMELAB_VARS); mkdir -p var/homelab; pki=$${KNOTS_PKI_HOME:-$$HOME}; \
	if [ "$${KNOTS_TLS:-internal}" = internal ]; then $(HOMELAB) scripts/homelab/ca.sh trust-nss "$$pki"; fi; \
	KNOTS_PKI_HOME=$$pki KNOTS_USERS_FILE=$(CURDIR)/infra/homelab/secrets/demo-users.txt \
	KNOTS_TOTP_FILE=$(CURDIR)/infra/homelab/secrets/demo-totp.txt \
	NODE_EXTRA_CA_CERTS=$$([ "$${KNOTS_TLS:-internal}" = internal ] && echo $(CURDIR)/infra/homelab/knots-homelab-ca.crt) \
	KNOTS_HTTP_URL=http://$${KNOTS_HOSTNAME}$$([ "$${KNOTS_HTTP_PORT}" = 80 ] || echo ":$${KNOTS_HTTP_PORT}") \
	SMOKE_VIA=$(HOMELAB_SMOKE_VIA) pnpm --filter @vibesoar/e2e exec node ../scripts/homelab/smoke.mjs
.PHONY: homelab-traffic
homelab-traffic: ## Homelab: read traffic for the shadow windows, every demo person reads their pages (ROUNDS=<n>, default 1)
	pnpm --filter @vibesoar/e2e exec playwright install chromium >/dev/null
	$(HOMELAB) ROUNDS=$(ROUNDS) scripts/homelab/traffic.sh
homelab-test: ## Homelab: unit tests and types of the homelab scripts
	cd scripts/homelab && MYPYPATH=. uv run mypy init.py tunnel.py snapshot.py cti_secret.py readable_context.py site_file.py tests/test_homelab.py tests/test_public_proxy.py \
		tests/signin_probe.py tests/test_snapshot.py tests/test_traffic.py tests/test_demo_breaches.py tests/test_readable_context.py \
		tests/test_site.py
	uv run pytest --import-mode=importlib -p no:cacheprovider scripts/homelab/tests -q

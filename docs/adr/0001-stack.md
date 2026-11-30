# ADR 0001: Technology stack

- Status: accepted
- Date: 2026-10-29

## Context

The demo targets the security team of a large bank. It must run self-hosted and offline (NFR-01), be built in parallel by several coding agents, and share one contract between backend and web app. The first draft of the backlog used TypeScript front to back. The team prefers not to use JavaScript or TypeScript for the backend.

## Decision

- **Backend in Python 3.13**: API, worker and all backend packages (contracts, db, policy, audit, markdown, connector SDK, mock connectors, compliance). Typed with mypy strict and Pydantic v2.
- **TypeScript only where the browser requires it**: `apps/web`, the generated `packages/contracts-ts`, and the Playwright `e2e/` suite.
- **Contracts**: Pydantic models are the single source of truth. `openapi.json` is exported from them; orval generates the TypeScript client, zod schemas and MSW mocks. CI fails if the generated code is stale.
- **Markdown**: one renderer on the server (markdown-it-py + nh3). The web composer previews through the API, so the preview equals the stored result, and sanitizes again with DOMPurify.

| Topic | Choice |
|---|---|
| API | FastAPI, Pydantic v2 |
| Database | PostgreSQL 16, SQLAlchemy 2 (async, psycopg 3), Alembic |
| Queue | Procrastinate on PostgreSQL |
| Auth | Keycloak, Authlib |
| Web | React 18, Vite, TanStack Router and Query, CSS modules |
| Logs and metrics | structlog, prometheus-client |
| Tests | pytest, Vitest, Playwright |
| Tooling | uv (`uv.lock`), pnpm (`pnpm-lock.yaml`), ruff, mypy, ESLint, Prettier, root `Makefile` |
| Supply chain | pip-audit, pnpm audit, CycloneDX SBOM and license allowlist for both ecosystems |

## Alternatives considered

- **Python for the API only, TypeScript for worker and packages.** Rejected: policy, audit chain and connector logic would exist twice. Two audit implementations doubles the audit surface for a bank.
- **TypeScript everywhere** (original draft). Rejected by team preference.
- **Celery with Redis as queue.** Rejected: adds a component; Procrastinate keeps the queue in PostgreSQL.

## Consequences

- Two toolchains. The root `Makefile` hides this behind `make setup`, `make dev`, `make typecheck`, `make lint`, `make test`.
- Offline installs need a Python wheelhouse in addition to the pnpm store and container images (documented in the runbook).
- Web agents never import backend code. They depend only on `openapi.json` through `packages/contracts-ts`.

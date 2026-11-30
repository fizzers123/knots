# ADR 0003: Shared API kernel and module setup hooks

- Status: accepted
- Date: 2026-10-30
- Extends: backlog section 3, Python conventions ("each API module exports a `router`; the apps discover them, feature issues never edit `main.py`")
- Introduced by: contract change `aa83847`

## Context

Wave 1 started eight API modules in parallel. The only convention was that each module exports a `router`. That left two gaps:

1. Every module needed the same pieces: a database session per request, the authenticated principal, a uniform error body, and a way to write domain events to the outbox. Built eight times, they would differ in error format, transaction handling and logging of input values.
2. Some modules need more than routes: authentication needs a middleware that turns the session cookie into a principal, the activity module installs rate limits, JIT access runs a revocation loop in the app's lifespan. Without a hook they would have had to edit `main.py`.

## Decision

A small kernel in `apps/api/src/vibesoar_api/kernel/`, owned by the orchestrator:

| Module | Contents |
|---|---|
| `kernel.errors` | `ApiError` and handlers that turn every error into the contract's `ErrorResponse`. Validation errors never echo input values (NFR-07) |
| `kernel.db` | One async engine per process and `get_session`, a transaction per request. Routes that return sensitive data commit their read-audit record before they return |
| `kernel.principal` | `Principal` and `get_principal`. The auth module sets `request.state.principal` |
| `kernel.events` | `emit()` writes a domain event to the outbox in the caller's transaction |

Discovery (`vibesoar_api.discovery`) mounts the `router` of every direct subpackage and then calls its optional `setup(app)`, both sorted by package name. `main.py` also disables Swagger UI and ReDoc, because both load assets from a CDN (NFR-01). The schema stays at `/openapi.json`.

## Consequences

- Feature issues never edit `main.py`. Middleware, exception handlers and background loops live in the module's own `setup(app)`.
- All errors have one shape, and no module logs or returns rejected input.
- The order of setup hooks is alphabetical by package. A hook must not depend on another module's hook having run first.
- The kernel is shared code: changing it is a contract change, made by the orchestrator only.
- Background loops in `setup(app)` (JIT revocation) run in every API replica. They must be safe to run side by side (the JIT sweep uses `FOR UPDATE SKIP LOCKED`).

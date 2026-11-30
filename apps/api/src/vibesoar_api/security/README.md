# Security hardening (`vibesoar_api.security`, VS-040)

`setup(app)` (found by discovery) installs, outermost first:

0. **The unhandled error log** (AN-069, see below): every unhandled error of a request is
   logged once, by KNOTS, without its text, and never reaches the server.
1. **Security headers** on every response, unhandled errors and middleware answers
   included (NFR-11). The stack is wrapped *outside* Starlette's `ServerErrorMiddleware`,
   so no 500 leaves without them, whatever order other modules add middleware in.
2. **CORS** locked to the web origin (`VIBESOAR_AUTH_WEB_BASE_URL`) plus
   `VIBESOAR_SECURITY_CORS_ORIGINS` (comma separated). Credentials allowed, so `*` is
   refused at startup; in production every origin must be https.
3. **Trusted hosts**: `VIBESOAR_SECURITY_ALLOWED_HOSTS`; in production the web origin's
   host by default (`*` refused), any host locally. Other `Host` values get 400.
4. **Cross-origin write guard** (CSRF defence in depth next to `SameSite=Strict`): POST,
   PUT, PATCH and DELETE with an `Origin` that is neither allowed nor the API's own, with
   `Origin: null`, or with `Sec-Fetch-Site: cross-site|same-site` and no `Origin`, get
   `403 forbidden`. Requests without both headers are not from a browser and pass.
5. **Rate limits** (`429 rate_limited`, `Retry-After`), per client address first, and a
   429 there stops before any finer key is created: `/api/v1/auth/*` per address
   (ceiling), then per address plus login-flow cookie; mutations per address (ceiling),
   then, inside the session middleware, per resolved user (per address without a
   session; an unresolved cookie never creates a key). Buckets are LRUs with
   `SECURITY_RATE_LIMIT_MAX_KEYS` entries. Health and reads are not limited.
6. **Database role check** for `/readyz` and startup (VS-011 review M6, see below).
7. A generic **500 handler**: `ErrorResponse` `internal` and an `X-Request-Id` header,
   nothing else.

`python -m vibesoar_api` runs uvicorn with `server_options()`: forwarding headers
(`X-Forwarded-For`, `X-Forwarded-Proto`) only from `VIBESOAR_TRUSTED_PROXIES`
(addresses or networks, required in production), and no `Server` banner.

## Unhandled errors (AN-069)

Starlette's `ServerErrorMiddleware` answers an unhandled error with the generic 500 and
then re-raises it for the server to log; uvicorn's `uvicorn.error` logger would print the
whole traceback, and a database error's text carries its SQL, its parameters and a
constraint's DETAIL, which can hold row values (NFR-07, NFR-15).
`UnhandledErrorMiddleware` (`unhandled.py`) is the outermost layer: it catches the error,
so nothing reaches the server, and writes exactly one structured line:

| Key | Value |
|---|---|
| `event` | `unhandled error` |
| `error` | the exception class (`IntegrityError`) |
| `chain` | qualified classes of the error, its causes, contexts and group members (at most 8) |
| `frames` | per class of the chain, `module:line` of each frame (the innermost 40) |
| `request_id` | a fresh uuid4, also sent as `X-Request-Id` on the 500 (an inbound one is ignored) |
| `method`, `route` | the HTTP method (or `websocket`) and the route template, never the path |

Never the message, the SQL, the parameters, the locals or function names. The rule holds
in every profile and for every way the app is served (`python -m vibesoar_api`, the
uvicorn CLI, a reload), because it lives in the app, not in uvicorn's log config. An
error before any answer started (one of an outer middleware) gets the generic 500 there,
with the enforced headers; after the answer started (a stream) it is only logged, and
uvicorn closes the connection. A websocket closes with 1011.

### The lifespan and the process (AN-080)

The middleware also wraps the lifespan. It installs the event loop's value-free handler
(`vibesoar_db.logs.install_loop_handler`: a task nobody awaited and a failing callback are
one line, `background task failed`, with `kind` and the class chain, never the text or
the callback's arguments). A failed startup or shutdown is one line, `startup failed` /
`shutdown failed`, with `error`, `chain`, `frames`, and `sqlstate` and `reason` when there
is one (an enum `reason` of the error, or a registered class: `ContentUnavailableError` is
`config_unavailable`). The traceback text Starlette hands uvicorn is emptied, and the error
is re-raised, so uvicorn still logs `Application startup failed. Exiting.` and stops.

`python -m vibesoar_api` sets up the one value-free log setup of the process first
(`vibesoar_db.logs.configure_process_logging`, see `packages/db/README.md`, "Value-free
logs") and runs uvicorn with `log_config=None`, so uvicorn's own lines pass the same
formatter; then it loads `DbSettings`, so a malformed database URL stops the start before
uvicorn runs, by its part (`DatabaseUrlError`, `database_url_host`, ...). The
`unhandled error` line keeps AN-069's keys exactly.

With `VIBESOAR_API_RELOAD=true` (`make dev` only) uvicorn serves from a child process
started fresh, which never runs `python -m vibesoar_api` as the program. Uvicorn builds the
app there with the factory `vibesoar_api.reload:app`, which sets up the same logs and the
API's reason codes in the child first (AN-084). The reloader's own lines (the watched
directories, its pid, watchfiles' change count) are `withheld` templates. Without reload
the start is unchanged. `vs-signals` and `vs-inventory` use the same setup (see
`packages/db/README.md`, "Value-free logs").

## Profiles

`VIBESOAR_ENVIRONMENT` is `local` or `production`. Unset, it is `production` unless the
web origin is on a loopback host, so a forgotten variable fails closed. Compose and
`make dev` run `local`. Production: HSTS, https origins, trusted proxies required,
role check always strict.

## Headers

| Header | API value |
|---|---|
| `Content-Security-Policy` | `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`; a route that serves stored files (`getAttachment`, ADR 0023 A7) may only strengthen it to `sandbox; ` plus this policy |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains`, production profile only |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Referrer-Policy` | `no-referrer` |
| `Permissions-Policy` | every powerful feature `=()` |
| `Cross-Origin-Opener-Policy` / `-Resource-Policy` | `same-origin` |
| `X-Permitted-Cross-Domain-Policies` | `none` |
| `Cache-Control` | `no-store` unless the route sets its own; always `no-store` when the request carries the session cookie or `Authorization`, unless the route's own value already contains `no-store` (for example `private, no-store`) |

Routes cannot weaken the enforced headers; `Server` and `X-Powered-By` set by the app are
removed. The web container sends the same set from `infra/docker/nginx.conf`, with the
web CSP of `apps/web/index.html` plus `frame-ancestors 'none'` (a meta tag cannot carry it).

## Database role check

Each service checks its login role (`session_user`) before it works: the API at startup
and on `/readyz`; the worker, activity consumer (`python -m vibesoar_api.activity`),
identity reconciler and audit writer (`vs-audit append`) with `enforce_startup(Service.X)`.
The check lives in `vibesoar_db.dbrole` and `vibesoar_db.rolecheck`, so the worker and
`vs-audit` need no API package; `security/dbrole.py` and `security/rolecheck.py`
re-export it, and `SecuritySettings` extends `vibesoar_db.rolecheck.RoleCheckSettings`
(same profile, same variables). The role must not be superuser, `BYPASSRLS`, `REPLICATION` or
`CREATEROLE`, a member of such a role or of `pg_read_all_data`, `pg_write_all_data`,
`pg_read_server_files`, `pg_write_server_files` or `pg_execute_server_program`, owner (or
member of the owner) of a table, view or sequence in `public`, owner of `public` or of the
database, or allowed to `CREATE` in `public`. API, worker and consumers must be members of
`app_rw` and not of `audit_append`; the audit writer of `audit_append` and not of `app_rw`.

| `VIBESOAR_SECURITY_DB_ROLE_CHECK` | Startup | `/readyz` (API) |
|---|---|---|
| `strict` (the only mode in production) | refuses on a violation; the API starts but stays unready when the check cannot run, the other services exit | `503 {"status":"unready","checks":{"dbRole":"fail"\|"unknown"}}` |
| `warn` (local default) | logs a warning with role and violations | `200`, `checks.dbRole: "warn"` |
| `off` (local only) | nothing | unchanged |

The probe opens one short-lived connection (`VIBESOAR_DATABASE_URL`, 3 s timeout) at
startup and again when `/readyz` asks after `VIBESOAR_SECURITY_DB_ROLE_CHECK_TTL_SECONDS`
(60 s); concurrent `/readyz` calls share one probe. Role name and violations go to the log
only, never to the unauthenticated endpoint. When the check cannot run, the line names
the error's class, its `reason` code and its `sqlstate` (AN-084): the database's answer
(`database_unreachable`, `database_authentication_failed`, `database_missing`, ...),
`database_timeout` when the check outran its timeout, `database_role_missing` when the
login has no row in `pg_roles`. Never the error's text, which names the host, the user
and the database. `make dev` and compose run every process with
its login (`vibesoar_app`, `vibesoar_audit`), so the check reports `ok`; since migration
0010 the tables belong to the NOLOGIN role `vibesoar_owner` (`docs/threat-model.md`, M6).

## Settings (`VIBESOAR_` prefix)

`ENVIRONMENT` (`local` | `production`), `TRUSTED_PROXIES`, `SECURITY_ALLOWED_HOSTS`,
`SECURITY_CORS_ORIGINS`,
`SECURITY_HSTS_MAX_AGE_SECONDS`, `SECURITY_DB_ROLE_CHECK`,
`SECURITY_DB_ROLE_CHECK_TTL_SECONDS`, `SECURITY_DB_ROLE_CHECK_TIMEOUT_SECONDS`,
`SECURITY_RATE_LIMIT_AUTH_PER_WINDOW` (30), `SECURITY_RATE_LIMIT_AUTH_PER_ADDRESS_PER_WINDOW`
(120), `SECURITY_RATE_LIMIT_MUTATIONS_PER_WINDOW`
(120), `SECURITY_RATE_LIMIT_MUTATIONS_PER_ADDRESS_PER_WINDOW` (600),
`SECURITY_RATE_LIMIT_WINDOW_SECONDS` (60), `SECURITY_RATE_LIMIT_MAX_KEYS` (50 000).

The limiter is in memory per process, like the session store: a scaled API needs a
shared store. Behind a reverse proxy the client address comes from uvicorn, which trusts
`X-Forwarded-For` only from `VIBESOAR_TRUSTED_PROXIES`; this module never reads it itself.

## Scanning

`scanners/` holds the scanner configuration: project Semgrep rules (`semgrep.yml`, also
run offline in `make lint` as VL-10, `packages/lint/`), the gitleaks config (narrow allowlist on
the rule match) and triaged history fingerprints (`gitleaks-ignore`), and the documented
ZAP exceptions (`zap-exceptions.toml`). The SHA-256 pins of the Semgrep registry packs
(`semgrep-packs.sha256`) and their fetcher (`fetch_semgrep_packs.py`, which downloads them
into `vendor/semgrep/`) live in `scripts/security/`: a build tool that fetches over the
network does not ship in the API package or its image (AN-076). `make sast`, `make secrets`,
`make semgrep-packs`, `make zap-gate REPORT=...` and `make dependency-review
BASE=origin/main` run locally; `sast` and `secrets` print `SKIPPED` without the tool. CI
always runs them with digest-pinned images, plus a real ZAP passive scan of the API
(`dast:zap`, gated by `zapgate.py`); SBOMs are artifacts of every pipeline.

## Tests

`apps/api/tests/security/`: headers, CORS, origin guard, rate limits, role check (fakes
and real PostgreSQL roles), migration 0010 and its prerequisites (`test_m6_migration.py`,
on a throwaway database migrated to head), the ZAP baseline passive rules against `create_app()`
(`test_zap_baseline.py`), the ZAP gate, the startup checks of every service, trusted
hosts and proxies, the nginx headers, the CI scanner pins and the threat model. The
unhandled error log in process (`test_unhandled_middleware.py`) and through a real uvicorn
server (`test_unhandled_log.py`: the real API started by `vibesoar_api.__main__` in a
subprocess, a throwaway database, an error in a route, at commit and while streaming,
every line of the process read, and a failed startup).

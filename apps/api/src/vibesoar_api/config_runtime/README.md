# `vibesoar_api.config_runtime`: the active RBAC version in every API process (CF-021)

ADR 0017, section 2 step 6 ("Activation"), and guardrail G16. The life cycle (sync, deploy, promote, rollback) is `vibesoar_api.config` (CF-020); this module only **loads** what the life cycle activated, verifies it in this process, and makes every request decide with one version.

**Every domain (FT-040).** The RBAC loader the app creates also creates one loader per other domain of the registry (`vibesoar_policy.config.domains`: `sla` today), with the same checks through the domain's `ConfigDomainSpec` (its hash against the activation's audit record, its guardrails, its suite at the commit, the integrity sweep with the recompile from git). The snapshot carries their loaded versions in `others`; a request binds each with its spec (`use_sla` for `sla`), `policyVersion` stays RBAC's, and the snapshot is available only when every activated domain has a loadable version (G16). Only RBAC has a shadow evaluation.

## What it does

| Part | Where | What |
| --- | --- | --- |
| Loader | `core/loader.py` | Polls the newest `config_activations` row at most every 5 s. A new version is loaded only after every check passed **in this process**, then the snapshot is swapped |
| Checks | `core/verify.py` | The hash of the stored `compiled` value (canonical text) equals `compiled_sha256` **and** the `compiledSha256` of the audit record of the promotion; `load_compiled` (G1 to G17); the guardrail sweep; the version's access suite (`config/rbac/tests/*.yaml` at its commit) |
| Snapshot | `middleware.py`, `core/context.py` | One `Snapshot` per request: `active_policy()`, the kernel's `policyVersion` and the shadow candidate for the whole request |
| Shadow evaluation | `core/shadow.py`, `authz/guard.py` | Every `authorize()` is decided again with the version in TEST; counts only, flushed every minute |
| Approvals in flight | `core/in_flight.py` | `submission_label()`, `policy_of()`, `deciding()`: the stricter of the rules at submission and now (CF-T13) |
| Integrity sweep | `core/loader.py` | Hourly: the stored value is hashed again and the PROD commit recompiled from git |
| Readiness | `vibesoar_api.health` | `/readyz` gains `checks.config` and `checks.policyVersion`; 503 `config_unavailable` with nothing loadable; 200 `degraded` with `checks.configDegraded` while only `sla`, `compliance`, `privacy`, `insider` or `lint` is unavailable (FT-093, AN-012, AN-021, AN-074) |
| Scope | `scope.py` | Which domains refuse only their own routes (`SCOPED`: `sla`, `compliance`, `privacy`, `insider`, `lint`), their reason codes, and `require_domain` for those routes |
| Metric | `core/metrics.py` | `knots_config_version_info{domain,version}` = 1 for the version this process runs (`code` before any activation) |

The files of `core/` are the same, byte for byte, as `vibesoar_worker.config.core` (the two apps never import each other). `apps/worker/tests/config_loading/test_worker_runtime.py` fails when the copies differ: change the API copy and copy the folder.

## States of a process

- **No activation yet** (before CF-020 activates the baseline): the code's rules decide, `policyVersion` is `code`. Nothing is written.
- **Loaded:** one `config_loads` row (`loaded`, `last_seen_at` moves on every poll), one `access_test_runs` row (environment `PROD`, this process), one `config.loaded` event.
- **Refused** (hash mismatch, unreadable, guardrails or access suite failed): the process keeps the version it had, writes one `config_loads` row (`refused` with the refusal), one `config.load_refused` event (refusal code, check, counts, failed case ids) and sets the version `degraded`, so any platform admin may roll back. A refused version is not retried by the same process.
- **Nothing loadable** (the active version was refused, or a fresh process cannot verify it): `config_unavailable`. `/readyz` answers 503 and every request except `/healthz` and `/readyz` gets 503 `{"reason": "config_unavailable"}`. A broken document never means "allow" (G16).
- **A scoped domain with nothing loadable** (FT-093, NFR-12, ADR 0017 amendment of 2026-11-14; `scope.py`): `sla`, `compliance`, `privacy`, `insider` and `lint` fail closed only for the routes that need them. Ticket creation, a change of priority and the SLA policy list answer 503 `{"reason": "sla_config_unavailable", "domain": "sla"}` (`tickets.sla.select_policy`, `policies_in_force`), so no work item is ever created without its SLA; every compliance route (regimes, frameworks, reporting obligations and their clocks) answers 503 `compliance_config_unavailable` after authentication (`compliance.catalog`); every breach route answers 503 `privacy_config_unavailable` after authentication (`config.privacy`, AN-012; served by AN-013); every mutating insider case route (opening, revealing, extending, collecting, referring, closing) and the release of a legal hold over an insider case answer 503 `insider_config_unavailable`, while reads of existing cases keep working (`config.insider`, AN-021; served by AN-022 and AN-024); a content promotion refuses with `lint_config_unavailable` while sync and the editor show the KNOTS findings with the note `bank_rules_unavailable` (`vibesoar_policy.config.lint.active`, AN-074; the gates are AN-071's). Every other route keeps working with the RBAC version loaded. `/readyz` stays 200 with `status: degraded`, `checks.config: degraded` and `checks.configDegraded: sla,compliance`; `/healthz` stays up. The sources of before (the `sla_policies` table, the compliance data directory) never decide in the version's place. RBAC, `connectors`, `detection` and `response` with nothing loadable still refuse every request.
- **Waiting for the record:** the audit writer chains the promotion within seconds. Until `VIBESOAR_CONFIG_PROMOTION_RECORD_GRACE_SECONDS` (60) after the activation the process keeps its version and tries again; then the version is refused as unverifiable (`no_promotion_record`).

## The integration with the life cycle (CF-020)

- The loader reads `config_activations` (newest `activated_at`) and the `config_versions` row it names; the row must be `in_prod` or `degraded`.
- The hash is checked against the audit record of **this activation**: the record of the activation's kind (`config.promoted_to_prod`, `config.baseline_activated`, `config.rolled_back` or `config.break_glass`) whose payload names the activation (`activationId`), the domain and the version (`toVersion` and `toCompiledSha256` for a rollback, `version` and `compiledSha256` otherwise). An older genuine record of the same version never vouches for a later activation, so a retired version set back to `in_prod` with a new `config_activations` row by SQL alone is refused and degraded. While the activation's event is still in the outbox the process waits past the grace period and refuses nothing. `app_rw` cannot write `audit_log` (CF-T7).
- A version of `origin: baseline` loads only when its compiled hash is the shipped baseline's (`compile_baseline`), at load and in the integrity sweep (`not_the_shipped_baseline`): a forged baseline row would skip the suite and the recompile from git.
- Shadow evaluation: while a version is `in_test`, the loader verifies it (its own hash, G1 to G17) and hands it to every request. Counts go to the `running` row of `config_shadow_evaluations` for that candidate against the PROD version this process runs. CF-020's deploy opens that row and sets running rows `aborted` when the candidate leaves TEST or PROD changes; the loader never opens a first window. A window that holds `VIBESOAR_CONFIG_SHADOW_MIN_HOURS` (24) and `VIBESOAR_CONFIG_SHADOW_MIN_DECISIONS` (1000) is closed as `completed` by the flush that fills it, and the next window opens at once; the gate counts the completed windows the promoter reviewed. Counts with no running window are dropped.
- No activation at all: the loader writes nothing (no baseline either; activating the baseline is CF-020's, opt-in with `VIBESOAR_CONFIG_BASELINE_ON_START`). The code's rules decide, which are the compiled shipped baseline byte for byte (CF-011's golden test), with `policyVersion` `code` (`test_loader.py::test_without_an_activation_the_code_decides`).
- From deploy-test on, `config.loaded` and `config.load_refused` carry the version's `justification`; none is an activity entry (BD-001: no work item).

## Shadow counts

`same`, `newly_allowed` and `newly_denied` by outcome (`deny` < `allow_masked` < `allow`), in total and per role, action, ticket type and reason pair (`ShadowBreakdown`). The role is the most privileged role the subject holds (`role_order`), so every decision counts once. A candidate that raises is recorded with the reason `error` and counts as a denial; it never fails the request. No user, ticket or value is kept, not even in memory. At most 2000 pairs per evaluation; more go to the totals only.

Benchmark (`test_shadow.py::test_the_latency_overhead_of_shadow_evaluation_is_under_2_ms_at_p95`, 3000 `authorize()` calls each, p95 per call): about 4 µs without a candidate and 11 µs with one, so the overhead is about 7 µs, against the budget of 2 ms.

## Approvals in flight

`submission_label()` is the `policyVersion` to store when an item enters `waiting_for_approval`. `deciding(await policy_of(session, row.policy_version))` decides under `stricter_policy(submitted, current)`: per request type, risk class and fixed requirement, the one with more steps (at an equal count the current one). The call sites (tickets, identity, portal, action runs, access sessions) belong to their modules; the tickets path is the first (see the CF-021 report).

## The session the loader uses

The loader reads the database the requests read: the kernel's engine, or the `get_session` a test app overrides. It is created when the **first request** arrives while the app's lifespan runs (that request waits for the first load), because a test harness sets its overrides after starting the app; without a lifespan no loader runs. A test app that overrides other dependencies but not `get_session` has no database of its own, so no loader runs and its requests decide with the code's rules. A production app has no dependency overrides, so its loader reads the kernel's engine.

## Settings

| Variable | Default | Bounds |
| --- | --- | --- |
| `VIBESOAR_CONFIG_POLL_SECONDS` | 5 | > 0, at most 5 |
| `VIBESOAR_CONFIG_SHADOW_FLUSH_SECONDS` | 60 | > 0, at most 300 |
| `VIBESOAR_CONFIG_SHADOW_MIN_HOURS` | 24 | > 0, at most 720 |
| `VIBESOAR_CONFIG_SHADOW_MIN_DECISIONS` | 1000 | at least 1 |
| `VIBESOAR_CONFIG_INTEGRITY_SWEEP_SECONDS` | 3600 | > 0, at most 86400 |
| `VIBESOAR_CONFIG_PROMOTION_RECORD_GRACE_SECONDS` | 60 | 0 to 3600 |
| `VIBESOAR_CONFIG_PROCESS_INSTANCE` | `api:<host>:<pid>` | `^[a-z0-9][a-z0-9_.:-]{0,127}$` |
| `VIBESOAR_FLOWS_REPOSITORY` | none | the content repository (C10); without it a commit version's suite cannot run and the version is refused |

## Tests

`apps/api/tests/config_runtime/`: the loader against a scratch database (tampered value, missing record, guardrail and suite refusals, two processes within 10 s, the integrity sweep), the snapshot middleware (no request mixes versions, 503 and `/readyz`), shadow evaluation (100 % same, GP-009 removed, errors, the benchmark), approvals in flight, and `policyVersion` on a request without a caller.

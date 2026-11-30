# KNOTS connectors: summary of the run (2026-11-03)

The sixth run, after VibeSOAR, KNOTS, KNOTS LIVE, GAPS and CONFIG: connectors and actions as versioned content, as the user asked on 2026-11-02 ("where is the code that fetches the Defender data?"). The plan is [CONNECTORS_BACKLOG.md](CONNECTORS_BACKLOG.md), the design [ADR 0018](../../adr/0018-connectors-and-actions-as-versioned-content.md) (accepted with K1 to K18 as recommended; K15 amended by BD-001), the run state [BUILD_PROGRESS.md](../build-run/BUILD_PROGRESS.md).

## What you get

| Issue | What you get |
|---|---|
| CN-001 Contracts, migration, policy | Migration 0020 (`connector_versions` with insert-only content and a status state machine, checks, test, scenario and shadow runs, append-only `connector_activations`, `connector_loads`, `action_runs` versions); `vibesoar_contracts.connector_content`; the `connector.*` rules and the promotion gate in `vibesoar_policy.connectors` |
| CN-010 Kinds in code | The contract of every action and query (params, targets, risk floor, blast-radius ceiling, dry-run modes, write budget, tier 0) in `vibesoar_connector_sdk.kinds`; golden `GET /actions` byte-equal |
| CN-011 Schema and compiler | Safe YAML (no anchors, aliases, tags, duplicate keys, look-alikes), a strict schema, a compiler with canonical JSON and SHA-256, the guardrail suite, the structural diff |
| CN-012 The broker | `RequestBroker`: secrets only through the provider, egress allowlist with a pinned, checked address, paths below the base path, bounded headers, read mode, write budget, redaction, codes-only logs; `DeclarativeConnector` byte-equal to the old client |
| CN-013 The baseline | 17 definitions in `connectors/` reproducing today's wire byte for byte (golden wire log of 212 requests) |
| CN-014 One loader | The API and the worker build their connectors from the definitions; fail closed (`UnavailableConnector`), no fallback to code; every action run records its planned and executed version |
| CN-020 The life cycle in the API | 21 routes: sync, validation, deploy to TEST with a justification, owner approval bound to hashes, the gate, four-eyes promotion, degraded, bounded rollback, emergency stop and resume by another person, evidence, as-of; `vs-connectors check|activate|stop` (break-glass with a signed checkpoint) |
| CN-021 Activation, shadow, cut-over | Every process polls the switch (≤ 5 s), verifies and replays the version in-process before swapping it; read shadow (every 4th poll, counts only) and plan shadow; default `content`, the old client deleted |
| CN-022 Scenarios and generated checks | Read purity against mock world digests, target confinement, idempotency, error mapping, the authors' scenarios, in a fresh TEST tenant per run; `make connectors-test` |
| CN-023 Action scripts | Python actions in the flow sandbox (Landlock, seccomp, no network, no environment), talking to the broker over a channel; 100 % line coverage of the script's test |
| CN-024 Demo content, canaries, reset | Scenarios and fixtures for every definition; the reset step `connectors`; a dry-run canary per action on canary entities and the source's flow canaries after every switch |
| CN-030 Admin → Connectors | The list, the connector page ("How KNOTS calls it"), versions and diffs, tests, shadow, the gate, owner review, stop and resume, rollback, evidence for internal audit; the flow page links its input connector |
| CN-031 Native mode, the first real changes | The mock world serves Defender XDR in Graph's own shape and Defender for Endpoint's machine routes; `defender-xdr` v2 (native mapping) and `endpoint.isolate` v2 (look up, then isolate; refuses a name that is not unique) |
| CN-040 End to end, review, threat model | `e2e/tests/08-connectors.spec.ts` (the user's question answered in the UI, both changes through TEST, shadow, four-eyes and the owner team, a version that breaks a canary degraded and rolled back, the emergency stop, the evidence); the security review (8 Medium, all fixed by the CN-040 contract change; Lows listed); threat model section 15 (CN-T1 to CN-T18, each mitigation with its test); runbook section 15; demo script add-on F and Demo C step 9 |

## Proof

| Where | Result |
|---|---|
| e2e, isolated stack `knots-cn-6` (CN-040) | See the CN-040 report: the connectors spec after a live reset, the full suite and `demo-play` with 0 failed |
| `make check` | Passes on `cn-040-connectors-e2e` |
| knots-test, knots-prod | Pending: steps 2 and 3 of "After the issues" (the orchestrator, and production only on the user's word) |

## Security review (CN-040)

Eight Medium findings, each fixed with a test in the CN-040 contract change ([threat model section 15](../../threat-model.md), CN-R1 to CN-R8): an activation that borrowed an older audit record; the start-up race that degraded every baseline version when the worker polled before the audit writer; break-glass past `restorePrevious: blocked`; a broad allowlisted network lifting a KNOTS service network; a purity proof that passed on a failed request; a script retried with a fresh write budget after a write; the stricter approval requirement of the executing version; a backtracking param pattern blocking the worker. Two Lows fixed alongside (a second rollback offered back to the removed version; the evidence's canary run ids). Open Lows are listed as CN-R11 to CN-R24.

## Open items

- The Lows CN-R11 to CN-R24 of the threat model.
- ADR 0017's `connectors` domain (CF-053): instances as configuration, owner approval of a new instance or base URL; until then one mock world instance from env (K9).
- GitLab with verified pushers or signed commits before production (KT-N7, CN-T18).
- The action catalog is built once per process: a promotion that raises a risk class is enforced at execution (CN-R7), and planned with the new class only after a restart.

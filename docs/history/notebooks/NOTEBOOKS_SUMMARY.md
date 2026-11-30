# KNOTS notebooks: summary of the run (2026-11-11)

This was the ninth run, after the VibeSOAR, KNOTS, LIVE, GAPS, CONFIG, CONNECTORS, LAYERS and REDESIGN runs. Its goal: turn every capability into a data product built by Bronze, Silver and Gold notebooks, as the user asked on 2026-11-05 ("everything should be Jupyter notebooks"; "a capability is the final normalised data KNOTS needs").

- **Plan:** [NOTEBOOKS_BACKLOG.md](NOTEBOOKS_BACKLOG.md).
- **Design:** [ADR 0021](../../adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md). NB1 to NB10 were settled on 2026-11-05, and the amendments ND1 to ND17 and ND11a apply.
- **The editor:** [ADR 0022](../../adr/0022-notebook-editor-with-claude.md).
- **Run state:** [NOTEBOOKS_PROGRESS.md](NOTEBOOKS_PROGRESS.md).

In short: each capability now declares, in code, the Gold datasets it needs. Its notebooks live in `capabilities/<capability>/`: Bronze per source, Silver per source, one Gold, plus Decide, Enrich and Act. Every notebook has the life cycle of flows and connectors. The broker still keeps auth, egress and the ceilings, and it seals every fetched item into Bronze before any notebook sees it. A security review found six Mediums; all six are fixed, each with a test.

## What you get

| Issues | What you get |
|---|---|
| NB-003, NB-004 | The kernel measurements: 35 kernels in 1,454 MiB PSS, ticks under 5 ms p95, no growth in an hour (`docs/notebooks/kernel-measurements.md`). The capability page mockup, accepted by the user |
| NB-001, NB-002 | The data contracts (`vibesoar_contracts.capability_data`, `.silver`, `.notebooks`); migration 0027 with the Bronze outcomes, the Silver and Gold stores, the kernel leases and calls, the capability switches and equivalence runs; the gate per kind (`vibesoar_policy.notebooks`) |
| NB-010 to NB-013 | The notebook SDK (`knots.tick`, `fetch`, `advance`, `emit_record`, `knots.act`); declared requests and the capability folder, which compile byte-identically to today's definitions; the broker's per-item seal; the stores and the call queue |
| NB-014 (with its lease fixes), NB-015 to NB-017 | The kernel host: a lease per kernel, restarts, the daily restart, the per-kernel queue. The notebook life cycle in the API (`vibesoar_api.notebooks`, `vs-notebooks`); notebook tests, replays and scenarios in the worker; the capability page API |
| NB-020 to NB-026 | Bronze on notebooks: 29 notebooks, equal to the golden wire log byte for byte. The worker and the API read through kernels; read and request shadows; drop controls; canaries and lineage; promotion through a KNOTS release; the e2e suite on notebooks |
| NB-030 to NB-037c | Silver: the 8 normalise flows moved, 10 new Silver notebooks, the Silver runtime. The 9 Decide notebooks, byte for byte. The Gold runtime with scheduled ticks and incremental reads (ND11a, 25 ms p95 at 50,000 records). Canaries for Silver records, Gold and every Act switch |
| NB-040 to NB-043 | Gold per capability behind its switch (`legacy` or `gold`), each with its equivalence proof on the demo world. Detection alert to incident p95 2.8 to 3.3 s with Gold, accepted by the user |
| NB-050, NB-050b, NB-050c, NB-051 | Act notebooks, with the plan shadow. A run is planned on, re-checked against and pinned to the PROD Act version. Script-form Act candidates get their plan run and fail closed. The demo's two version-2 notebooks |
| NB-060, NB-060b | The demo reset commits `capabilities/`. `notebooks` is the default, and `content` stays the break-glass rollback for one release. Automation scenarios are read from `capabilities/` and fail closed |
| NB-070, NB-071, NB-072 | Platform › Capabilities (one page per capability; the old URLs redirect); the e2e suite on notebooks (`18-capabilities`); runbook section 18 and the docs |
| NB-073 to NB-076 | The notebook editor: code-server with Jupyter on draft workspaces, the KNOTS sandbox as its only kernel, Claude Code off until the `ai-assistant` switch, and the edit page |
| NB-080 | The security review, threat model section 18 (NB-T1 to NB-T19, each mitigation with its test, checked by `apps/api/tests/security/test_notebooks_threat_model.py`), the slot-9 proofs, and this summary |

## Proof

| Where | Result |
|---|---|
| Wave proofs | Slot 4 (J2, Bronze on notebooks), slot 6 (J4, every Gold switch on), slot 7 (J5, the new reset and defaults), slot 8 (J6, the full e2e suite). See NOTEBOOKS_PROGRESS.md |
| Slot 9 (NB-080), branch images with the six fixes | **Live reset:** `demo-play` ran with 0 failed and 2 blocked (product rules); the five switched capabilities read `gold` through the recorded-switch check. **Kernel probe in TEST:** a probe version of `detection/bronze-sentinel` evaded the lint and tried the mock world, the database and the API, by name and by address, plus three secrets files and `/proc/1/environ`. The worker's tests passed (7 run, 0 failed, 100 % coverage), the TEST runs passed, and the read shadow kernel completed 3 polls with 0 errors and 4 items the same. **The author's promotion:** refused, `403 own_commit`. **The source stop:** `sentinel` had 15 requests in 60 s before the stop, 0 in 120 s while stopped (counted at the mock world, TEST tenants included), and 10 in 60 s after another person resumed it. **e2e:** `06-admin`, `08-connectors`, `08-layers` and `18-capabilities` ran 39 tests, 38 passed. The one failure was `08-layers` "admin2 deactivates the lakehouse backend at once": the API showed the backend inactive, but the page still showed the button after 10 s; the rerun passed. **Verify:** `vs-audit verify` OK (3,743 records), `vs-layers verify` passed |
| The golden wire log | Unchanged for the whole run. Bronze and Act notebooks send its bytes (`test_notebook_equivalence.py`, `test_act_equivalence.py`) |
| knots-test, knots-prod | Pending: steps 2 and 3 of "After the issues". The orchestrator deploys knots-test; knots-prod only on the user's word |

## Security review (NB-080)

The review found six Mediums and no High. Each Medium is fixed by its own `[CONTRACT] (for NB-080)` commit and comes with a test that fails without the fix ([threat model section 18](../../threat-model.md), NB-R1 to NB-R6):

- **NB-R1:** with Claude off, the default, the editor ran one code-server for every platform admin. One admin could write into another admin's draft and then promote it past four-eyes. The editor now runs one confined code-server per person in every mode.
- **NB-R2:** the shared `app_rw` login could forge a switch to Gold that every consumer trusted. A Gold switch now counts only with its own `capability.switched` record.
- **NB-R3:** an intake notebook could choose its own `since`, so a skipped window was never fetched, never sealed and seen by no drop control. Only the tick's `since` is accepted now.
- **NB-R4:** the old flow and connector routes still changed notebooks; one person could restore a version past a blocked restore. They now answer 409 `moved_to_notebooks`.
- **NB-R5:** a flow kind's rollback could skip a degraded version and restore an older, blocked one. It now returns to the immediately previous version only.
- **NB-R6:** connector canary rounds sent requests to a stopped source. They now wait for the resume.

Twenty-five Lows and Infos are accepted with their reasons (NB-R7 to NB-R31). Most need the shared `app_rw` login (the LT-C5 class) or a notebook that has already passed four-eyes and code review.

## Open items

- The follow-ups of section 18:
  - the API's own database login (LT-C5), which closes NB-R7, NB-R12 and NB-R14;
  - fresh builtins per tick (NB-R8), a read-only kernel workdir and a sweep (NB-R9);
  - fencing after a lost lease (NB-R10), and a kill on stop (NB-R11);
  - the request shadow comparing records (NB-R17);
  - an equivalence run's own audit record and database-dated switches (NB-R18);
  - the plan shadow shown as waived without a PROD run, on top of NB-050c (NB-R30);
  - a backup ref and `gc.auto=0` for the content repository's `reset` (NB-R26).
- NB-090: build the base connectors from `capabilities/`, then remove `connectors/`, `flows/` and the `content` source (NB-061's findings).
- NB-091 (fan-out in Bronze), NB-092 (Gold for `indicators`, `sample_verdicts` and `vulnerabilities`; Sandbox stays on `legacy` until then), NB-093 (owner teams per capability).
- The ADR amendments from this run, for the user:
  - ADR 0021: section 17 of the threat model became 18;
  - ADR 0022 E3: a draft's open, submit and discard write an audit record, not an activity entry (BD-001);
  - ADR 0022 E1: the editor runs one code-server per person whether Claude is on or off (NB-R1).

# The demo's changes as notebooks (NB-051)

The first two real changes of ADR 0018 (K16, CN-031), `scripts/demo_connectors/`, as version 2 of their notebooks in `capabilities/` (ADR 0021, `docs/history/notebooks/NOTEBOOKS_BACKLOG.md` NB-051). The demo reset of NB-060 (`scripts/demo_capabilities.py`) commits only `capabilities/` (version 1); `scripts/demo_capabilities.py --changes` commits these documents on top of it as `admin1`, one commit per change, deploys both to TEST with admin1's justification and leaves the promotions to the demo.

```
scripts/demo_capabilities/
  detection/                                    # laid over capabilities/detection/
    bronze/bronze-defender-xdr.ipynb            # change 1 (in its kind's folder, FT-012)
    tests/test_bronze_defender_xdr.py
    fixtures/defender-xdr/alerts_v2.json
    scenarios/bronze-defender-xdr/alert-sent-again-is-read-once.yaml
    act/act-defender-endpoint-endpoint-isolate.ipynb    # change 2
    tests/test_act_defender_endpoint_endpoint_isolate.py
    fixtures/defender-endpoint/machines_by_name.json, machines_by_name_none.json,
                               machines_by_name_two.json, machine_isolate.json
    scenarios/act-defender-endpoint-endpoint-isolate/isolate-by-name.yaml, reimaged-name-refused.yaml
  tests/                                        # the proofs (pytest, not content)
```

| Change | Notebook | What changes | Commit message and justification (for `--changes`) | Life cycle |
| --- | --- | --- | --- | --- |
| 1 | `detection/bronze-defender-xdr` | a read change: the declared `alerts_v2` request reads Graph's own shape (`$filter`, `$orderby`, `$top`, next links with `$skiptoken`) and its record maps Graph's fields (`/id`, `/createdDateTime`, kind `alert`, no entity ids: `silver-defender-xdr` finds them in the evidence). `health`, `inventory` and the code cells are version 1's | `capabilities: detection/bronze-defender-xdr v2, the alerts in Graph's own shape (K16)`; "Defender XDR is read as the Graph security API answers it: alerts by $filter with next links, mapped from the alert's own id and createdDateTime instead of the mock world's annotation. Read shadow against PROD before the promotion." | `bronze_intake`: read shadow against PROD (at least 3 reviewed ticks), only `same`; four-eyes by `admin2` |
| 2 | `detection/act-defender-endpoint-endpoint-isolate` | an action change: `endpoint.isolate` looks each machine up by name (`machines_by_name`) and isolates it by its id (`machine_isolate`); a name with no machine is `not_found` (so the dry-run canary on `device:canary-ws-01` passes), one with two is `device_not_unique`. Two declared requests make its code the action's script (NB-011) | `capabilities: detection/act-defender-endpoint-endpoint-isolate v2, look the machine up by name, then isolate it (K16)`; "endpoint.isolate as Defender for Endpoint needs it: the machine looked up by its name, isolated by its machine id, and refused when the name is not unique. An action change: the CISO office approves it as owner before the promotion." | `act`: generated checks (purity of the dry run, target confinement, idempotency), scenarios, plan shadow (ND9); owner approval by `sbrunner` (CISO office, K5), then `admin2` |

**What is committed.** For each change, the capability folder as it is in the content repository (version 1) with the change's files over it: every other file stays version 1's, version 1's scenarios included, so version 2 also passes them (`bronze-defender-xdr`'s `credential-theft-alert` and `cursor-past-the-alert` do). Change 1 is the four `bronze-defender-xdr` files above, change 2 the eight `act-defender-endpoint-endpoint-isolate` files.

**Copied from CN-031, with two differences.** The declared requests are those of `scripts/demo_connectors/*/connector.yaml`, the Act notebook's code is `actions/endpoint_isolate.py` cell for cell (`ctx = action()` instead of `def run(ctx)`), the fixtures and scenarios are CN-031's (the scenarios byte for byte, `isolate-by-name` with its last step, the `device` query, which an Act notebook's scenario can run once NB-050 lets it reach the capability's requests notebook), except:

- the fixtures `machines_by_name-none.json` and `machines_by_name-two.json` are `machines_by_name_none.json` and `machines_by_name_two.json` (ND14: a fixture name has no dash); the test reads them by name, and their `why` names the notebook;
- the Act notebook names no `riskClass`: it is the kind's floor, `high`, as CN-031 wrote it.

**The mock world.** As for CN-031, `--changes` first switches PROD's Defender XDR to native (`POST /_world/prod/native`): version 1 then reads the same Graph alerts in the annotated shape, which is what makes the read shadow of version 2 report only `same`. A reset of the mock world switches PROD back; run `--changes` again after a reset.

## The proofs

`tests/test_bronze_defender_xdr_v2.py` (real sandboxed kernels; skipped only where the sandbox cannot run):

- **recorded comparison:** CN-031's `DeclarativeConnector` and version 2 in NB-014's kernel host (every fetch sealed first, ND3; health broker-direct, ND7) on one mock world: every request equal byte for byte (method, raw path and query, every header with its value, the body) and the same events and items, as shipped and with a page size of 7 (next links followed); the compiled requests and source block are CN-031's;
- **read shadow:** version 1 in PROD on a native world, version 2 as the candidate in its own kernel (`NotebookShadows`, NB-023): 3 compared polls, only `same`, sealed with step `shadow`; on a world that is not native the shadow is not all `same`;
- **notebook checks:** `make notebooks-test`'s checks on the overlaid folder all pass: test at 100 %, replay, TEST pipeline, error mapping, the new scenario and version 1's two.

`tests/test_act_endpoint_isolate_v2.py`:

- **the same calls on the fixtures** as CN-031's script (its `ReplayBroker` with the worker's manifest): a run, a dry run, two machines (`device_not_unique`), none (`not_found`), a `testing` run stopped at the write;
- **the same bytes at the product:** both through the worker's `BrokerChannel` on a `BrokerSession` of their own compiled definition, on fresh mock worlds: `isolate-by-name` (preview reads only, the run isolates exactly LAPTOP-ZH-0412 by its machine id) and `reimaged-name-refused` (refused before any write, in the preview as in the run) record equal requests byte for byte, equal answers and an equal world;
- **notebook checks:** the test at 100 % line coverage in the sandbox. The generated checks and the scenarios need the action sandbox to run an Act notebook in script form, which NB-050 adds (`apps/worker/src/vibesoar_worker/notebooks/README.md`, "Known limits": `ScriptsNotRun`); until then this test skips that part and says so, and once NB-050 is merged it asserts that every check passes.

```sh
uv run pytest scripts/demo_capabilities/tests
# the notebook checks on capabilities/ with these documents over it (a copy, never in place):
T=$(mktemp -d) && cp -r capabilities "$T/" && cp -r scripts/demo_capabilities/detection/. "$T/capabilities/detection/" \
  && uv run python -m vibesoar_worker.notebooks test --root "$T/capabilities" \
     detection/bronze-defender-xdr detection/act-defender-endpoint-endpoint-isolate
```

Do not run `pytest` on `scripts/demo_capabilities/detection/tests` in place: it leaves a `__pycache__` in the folder, which the folder rules refuse when it is committed (the overlay ignores it).

Synthetic data only: the demo's `.example` domains and the people of the demo seed.

**FT-012.** The two notebooks sit in their kinds' folders (`bronze/`, `act/`) as in `capabilities/detection/`; their tests stay byte for byte (they find the notebook in the flat copy every runner builds). On a demo repository from before the move, `scripts/demo_capabilities.py` first moves every notebook into its kind's folder (one commit of renames by `knots@privatbank.example`, one `notebook.layout_moved` record) and then syncs: no version changes.


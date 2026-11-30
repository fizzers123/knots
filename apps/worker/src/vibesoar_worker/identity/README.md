# KNOTS Simple Identity Governance in the worker (`vibesoar_worker.identity`, SM-012)

`decision_spec.py` registers the two decision points of the capability `identity` with `vibesoar_worker.flows.decisions` ([ADR 0016](../../../../../docs/adr/0016-knots-simple-capabilities-and-decision-flows.md)); `decisions.discover_specs` imports it in every process, including the confined scenario child, so it imports the contracts and the decisions module only.

| Point | Flow | Finding kinds | Message keys |
|---|---|---|---|
| `identity_sod` | `identity/decide-identity-sod.ipynb` (flow `simple-sod`) | `sod_conflict`, `privileged_entitlement`, `input_missing` | `identity.sod.*` |
| `identity_jml` | `identity/decide-identity-jml.ipynb` (flow `simple-jml`) | `grant_proposed`, `removal_proposed`, `privileged_entitlement`, `nothing_to_change`, `more_proposed`, `input_missing` | `identity.jml.*` |

- **Fail closed.** Both points are `fail_closed`: without a promoted flow, or when its run fails, the worker records `unknown` with risk `high`. The registered defaults (`sod_default`: the portal catalog's conflicts; `jml_default`: the role-template plan) are today's rules, kept as the reference the shipped flows are tested against (`apps/worker/tests/identity_decisions/`); a fail-closed point never uses them at runtime.
- **The catalog is the capability's.** A flow's findings must use these kinds and keys; anything else is `record_rejected` and falls back. The web texts are in `apps/web/src/identity/messages.ts`.
- **TEST pipeline.** Two synthetic inputs per point (`ticket:ACC-REQ-9000xx`, `ticket:ACC-JNR-900001`, `ticket:ACC-LVR-900001`, synthetic entitlement ids only).
- **Canaries.** `flow-simple-sod` and `flow-simple-jml` in `canary/definitions.yaml` (subjects `ticket:canary-sod-{run}`, `ticket:canary-jml-{run}`).
- The contexts are built by the API (`vibesoar_api.portal.records.sod_context`, `vibesoar_api.identity.decisions.jml_context`); their shape is in the module docstring.

# `config/response/`: the configured values of every playbook (FT-031)

The fifth domain of [ADR 0017](../../docs/adr/0017-configuration-as-versioned-content-rbac-first.md) (CF-055), as [ADR 0025](../../docs/adr/0025-soc-suppressions-and-guardrails.md) S6 decides: each playbook declares **what may be configured and within which bounds** in its own file, next to its steps (`configuration.schema`, a closed JSON Schema subset); the **values** are this versioned content, with the same life cycle as `rbac`, `sla`, `compliance` and `connectors`; **code keeps the ceilings**.

```
code ceilings  ⊇  the playbook's declared bounds  ⊇  the configured values
(action kind: risk floor, blast-radius ceiling (CG10); approvals.yaml floors (G4); NFR-16)
```

| File | What it holds |
| --- | --- |
| `<playbook-id>.yaml` | `schemaVersion: 1`, `playbookId` (the file's name), `playbookVersion` (the playbook version the values were written for) and `values` |
| `tests/*.yaml` | the bank's suite: per case a playbook, the values it relies on (or the refusal it expects), and a preview on a synthetic ticket (ready, approvals, per step whether it runs, its limit and approvals) |

The documents are directly in this folder, not in a `playbooks/` subfolder as ADR 0025 S6 sketches: the content layer of every domain reads `config/<domain>/*.yaml` and `tests/`, and this keeps it unchanged.

**Owner.** The team `soc-leads`, approving role `soc_lead` (ADR 0025, the user's Q1), a deployment setting (`VIBESOAR_CONFIG_RESPONSE_OWNER_GROUP`, default `soc-leads`), never content. A wider version needs the owner approval: a higher limit, a higher or removed `approvalFromRisk`, fewer excluded tiers, more days, a playbook given values for the first time, or any other changed value. A narrower one needs the two platform admins only. There is no shadow evaluation (no playbook runs in TEST against PROD data): the suite's previews are the evidence, and the gate waives the shadow check by rule.

## What the names mean in code

- `<name>Limit`, used as a step's `blastRadius: "{{ config.<name>Limit }}"`: the step's limit is the smallest of the catalog's, the action kind's ceiling and this value; above it, at least one approval (as above the catalog's limit). A playbook that declares a `maximum` above the kind's ceiling is not loaded (`playbook_bounds_above_ceiling`).
- `approvalFromRisk`: a human gate (one approval, never the starter) before every action step at or above that risk class, on top of the `approvals.yaml` steps.
- `excludedServiceTiers`: a step whose targets include a host of those inventory tiers does not start; the preview shows the error and the run is refused.

Every other value is rendered where the playbook writes `{{ config.<name> }}`; nothing is evaluated.

## What blocks a run

`preview` and `start` (and so every automation rule) refuse with a reason code, and no step starts:

| Reason | When |
| --- | --- |
| `playbook_config_missing` | no values for this playbook in the `response` version in force |
| `playbook_config_invalid` | a value of the wrong type or format, an unknown key, a required key missing (the schema path is named, never the value) |
| `playbook_config_outside_bounds` | a value outside the declared `enum`, `minimum`, `maximum` or `maxItems` (the declared bounds are within the code ceilings, checked first) |
| `playbook_config_version_mismatch` | the values were written for another playbook version |
| `response_config_unavailable` | the domain has an activation but no loadable version in this process (fail closed) |

The preview shows the configuration in force (`responseVersion`, `responseSha256`, `configSha256`, the values); `playbook.started` carries `responseVersion` and `configSha256`. A run keeps the configuration it started with, as it keeps its playbook version.

## Guardrails in code (`vibesoar_policy.config.response.guardrails`)

- **RSP1** one document per playbook, named by its `playbookId` (`document_not_its_playbook`);
- **RSP2** plain values: one-line strings that are never a placeholder, integers, booleans and lists of those (`config_value_not_allowed`);
- **RSP3** `<name>Limit` and `<name>Days` are integers of at least 1, `approvalFromRisk` a risk class, `excludedServiceTiers` service tiers each once (`config_value_outside_ceiling`).

Whether the values fit each playbook's own schema is checked by the worker, where the playbook and the catalog are, before any step starts (the reasons above).

## Version 1 is today

The shipped baseline (`packages/policy/src/vibesoar_policy/config/baseline/response/`, this folder byte for byte) gives every shipped playbook the values that reproduce the literals its file had before configuration: `isolationType: Full`, `iocExpirationDays: 90`, `purgeType: softDelete`, the catalog's blast-radius limits (5 devices, 50 mails, 10 users, 20 addresses), `approvalFromRisk: critical` (no shipped step is critical, so no extra gate) and no excluded tiers. The golden snapshot `packages/policy/tests/golden/response-2026-11.json` records it. The worker's tests prove that the canonical JSON of every shipped playbook's preview is equal with the literal file (`apps/worker/tests/playbooks/literal/`) and with the configured file under version 1.

Before the domain's first activation the shipped baseline decides, as the code's rules do for RBAC.

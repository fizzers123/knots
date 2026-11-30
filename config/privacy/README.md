# `config/privacy/`: personal-data breach handling (AN-012, ADR 0028 PD6)

> **Decision support, not legal advice.** KNOTS suggests a rating, computes the clocks and drafts. A person decides, and the bank's DPO and Legal check this document before production use (`validated: false` until they have).

The bank's method for personal-data breaches as versioned content ([ADR 0028](../../docs/adr/0028-personal-data-breach-handling.md) PD6, [ADR 0017](../../docs/adr/0017-configuration-as-versioned-content-rbac-first.md)): the same life cycle as every domain (sync, deploy to TEST with a justification, impact report, owner approval bound to the hashes, four-eyes promotion, degraded, bounded rollback, break-glass, loading with verification in every process). The code is `vibesoar_compliance.privacy` ([`packages/compliance/README.md`](../../packages/compliance/README.md#configuration-domain-privacy-an-012-adr-0028-pd6)).

| File | What it holds |
| --- | --- |
| `breach.yaml` | the controllers and their DPO teams, the vocabularies of an assessment (data categories with their marks `sensitive` and `clientIdentifying`, subject categories, likely harms), the risk method (the matrix `likelihood` x `severity` and its floors), the data-subject notice templates (four sections each), the retention |
| `tests/*.yaml` | the bank's privacy suite: 17 cases, 10 pinned (the rating per cell and floor, who signs off per controller, the signals an assessment gives, the templates the bank relies on) |

**Version 1 is the shipped baseline**, byte for byte (`packages/compliance/src/vibesoar_compliance/privacy/baseline/breach.yaml`; the golden snapshot `packages/compliance/tests/golden/privacy-2026-11.snapshot`). Nothing decided before the domain, so nothing holds the baseline: the first start (or the demo reset) activates it. The suite stays in the checkout: committing it is a change, version 2, through the life cycle.

**The owner is the CISO office, and the DPO has no veto on the method.** By the user's decision (ADR 0028 Q6, option B), `ciso-office` owns the domain through the existing setting `VIBESOAR_CONFIG_OWNER_GROUP` (approving role `approver`; `owner_for`, no new setting). ADR 0017's gate takes one owner approval from one owner team; it has no place for a second, group-scoped approval by a DPO team. So `ciso-office` approves the risk matrix, the floors and the notice templates, and two platform admins promote them. The DPO's judgment enters only as the author's input and as review outside the gate. An `approver` of `dpo-ch` or `dpo-eu` who is not in `ciso-office` is refused as owner (`no_rule`). **Every change needs the owner approval**, a higher floor as much as a lower one.

**Guardrails in code** (`vibesoar_compliance.privacy.guardrails`), on every compile and every load, whatever the owner approved:

| Guardrail | Refuses | Reason code |
| --- | --- | --- |
| PRV1 | a controller without a DPO team, a system team as DPO team, a jurisdiction that is neither `CH` nor an EU member state | `controller_without_dpo_team`, `system_team`, `controller_jurisdiction_invalid` |
| PRV2 | a missing `likelihood` x `severity` cell | `risk_matrix_incomplete` |
| PRV3 | a floor at `low` or naming a category outside the vocabulary; a matrix that gives a lower rating for a higher severity or likelihood (a floor could then lower a rating) | `floor_raises_nothing`, `floor_lowers_rating` |
| PRV4 | a notice template without one of `breach_type`, `consequences`, `measures`, `contact` | `notice_section_missing` |
| PRV5 | a retention below two years | `retention_too_short` |
| PRV6 | a vocabulary without `client_identifying`, `special_category`, `criminal_proceedings` or `credentials`, or one of them without its mark | `required_entry_missing`, `required_mark_missing` |

**The impact report** is the structural diff (no people, no shadow evaluation: a privacy version decides no access). A rating floor removed, a lower floor, a lower matrix cell, a shorter retention or a removed vocabulary entry is `wider`; controllers and template texts are `both`.

**A version that cannot load** stops only the breach routes: 503 `privacy_config_unavailable`, `/readyz` 200 `degraded` with `checks.configDegraded: privacy` (runbook section 14). Every other route keeps working.

**The controllers must match `rbac`.** The breach steps of the active `rbac` version (`breaches.<controller>.assessment`, `.draft`, `.notice`) name each controller's DPO team; when they do not, every breach decision is refused with `breach_steps_mismatch` (`vibesoar_policy.breaches`, fail closed). A new controller therefore needs both versions, `rbac` first.

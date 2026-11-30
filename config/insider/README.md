# `config/insider/`: the guardrails of insider risk cases (AN-021, ADR 0029 IR8)

> **Decision support, not legal advice.** KNOTS applies the floors and records the trigger; a person decides. The bank's DPO and Legal, and under SECO's guidance the employee representatives, check this document before production use (`validated: false` until they have).

The bank's limits for insider risk cases as versioned content ([ADR 0029](../../docs/adr/0029-insider-risk-cases.md) IR8, [ADR 0017](../../docs/adr/0017-configuration-as-versioned-content-rbac-first.md)): the same life cycle as every domain (sync, deploy to TEST with a justification, impact report, owner approval bound to the hashes, four-eyes promotion, degraded, bounded rollback, break-glass, loading with verification in every process). The code is `vibesoar_policy.config.insider` ([`packages/policy/README.md`](../../packages/policy/README.md#configuration-domain-insider-an-021-adr-0029-ir8)).

| File | What it holds |
| --- | --- |
| `guardrails.yaml` | the trigger kinds enabled (IR2), the legal entities covered with their country and rules (IRG8), the review period, one extension and the case duration, the collection window (IRG6), the retention after `no_finding` and `referred_hr` (IR6), the reveal's default and maximum duration and named readers (IR5), `dpiaReference` and `employeeNoticeReference` |
| `tests/*.yaml` | the bank's insider suite: 27 cases, 17 pinned (triggers accepted and refused, reveals, collections, review dates and extensions, deletions due) |

**Version 1 is the shipped baseline**, byte for byte (`packages/policy/src/vibesoar_policy/config/insider/baseline/guardrails.yaml`; the golden snapshot `packages/policy/tests/golden/insider-2026-11.snapshot`): the five trigger kinds of IR2, `example-privatbank-ag` (`CH`) and `eu-subsidiary` (`LU`) both under the Swiss rules (ADR 0029 Q5), the demo values of IR6, demo references. Nothing decided before the domain, so nothing holds it: the first start (or the demo reset) activates it, and `vs-config adopt` refuses it (`not_adoptable`). The suite stays in the checkout: committing it is a change, version 2, through the life cycle.

**The EU subsidiary.** By the user's decision (Q5, option B) cases about the employees of `eu-subsidiary` are enabled under the Swiss rules. Its entry carries the warning in `notes`, and IRG8 refuses an entity outside Switzerland under the Swiss rules without one: a production use for an EU subsidiary needs that country's check first (GDPR Art. 88 national rules; in Germany, for example, a works agreement under §87(1) Nr. 6 BetrVG). The Luxembourg rules are not verified.

**The owner is the DPO team `dpo-ch`.** By the user's decision (Q4, option B) through `VIBESOAR_CONFIG_INSIDER_OWNER_GROUP` (default `dpo-ch`, approving role `approver`; `owner_for`). It is independent of the team that investigates (`insider-risk`) and of the CISO office that directs it; owning the domain gives the DPO no read of any case. An `approver` of `insider-risk`, `legal` or `ciso-office` who is not in `dpo-ch` is refused as owner (`no_rule`). **A widening needs the owner:** a trigger kind enabled, a legal entity added, a longer period, a longer reveal, more readers, and every change of a reference, a country, the rules or the warning (`both`). **A narrowing needs only the two platform admins** of ADR 0017.

**Guardrails in code** (`vibesoar_policy.config.insider.guardrails`), on every compile and every load, whatever the owner approved:

| Guardrail | Refuses | Reason code |
| --- | --- | --- |
| IRG1 | a trigger kind that names a UEBA score, band, verdict or factor (`ueba_score`, `risk_score`, ...), enabled or not; a kind code does not know | `trigger_ueba_not_allowed`, `trigger_kind_unknown` |
| IRG6 | a collection window above 365 days | `above_ceiling` |
| IRG8 | a legal entity without a country code (missing or `other`); one outside Switzerland under the Swiss rules without its warning | `legal_entity_without_country`, `legal_entity_warning_missing` |
| INS1 | review period above 90 days, an extension above the review period, a case above 365 days (or a review period beyond it), retention above 90 days after `no_finding` or 10 years after `referred_hr` | `above_ceiling` |
| INS2 | a reveal above 30 days, a default above the maximum, more than 4 named readers | `above_ceiling` |
| INS3 | no `dpiaReference` (FADP Art. 22) or no `employeeNoticeReference` (SECO; ArGV 3 Art. 5 and 6) | `dpia_reference_missing`, `employee_notice_reference_missing` |

The floors that decide one case (IRG1 to IRG8 at opening, collection, reveal, extension, deletion) are `vibesoar_policy.config.insider.floors`; there is no key to switch one off, and the schema refuses any unknown key (a `watchlists` switch, for example).

**The impact report** is the structural diff (no people, no shadow evaluation: an insider version decides no access).

**A version that cannot load** stops only the mutating insider case routes and the release of a legal hold over a case: 503 `insider_config_unavailable`, `/readyz` 200 `degraded` with `checks.configDegraded: insider` (runbook section 14). Reads of existing cases keep working, and the retention sweep waits: it never deletes on an unknown configuration.

# Configuration as versioned content (`config/`)

The bank's configuration as documents, versioned in git and promoted with four-eyes ([ADR 0017](../docs/adr/0017-configuration-as-versioned-content-rbac-first.md)). In a deployment this folder lives in the content repository that flows already use (`VIBESOAR_FLOWS_REPOSITORY`, decision C10), as `config/<domain>/`. This copy in the KNOTS repository is the demo content: `scripts/demo_config.py` commits it to the demo repository `var/flows-repo`.

The first domain is `rbac`, the access rules; the second is `sla`, the SLA policies (FT-040); the third is `compliance`, the reporting regimes and control frameworks (FT-050); the fourth is `connectors`, the connector instances and step providers, secret references only (FT-061, [`connectors/README.md`](connectors/README.md)); the fifth is `detection`, the guardrails of the SOC's suppressions and the standing suppressions of KN-013 (FT-030, ADR 0025, [`detection/README.md`](detection/README.md)); the sixth is `response`, the values every playbook runs with, inside the bounds each playbook declares (FT-031, ADR 0025 S6, [`response/README.md`](response/README.md)); the seventh is `privacy`, the controllers, risk method and notice templates of personal-data breaches (AN-012, ADR 0028 PD6, [`privacy/README.md`](privacy/README.md)); the eighth is `insider`, the guardrails of insider risk cases: trigger kinds, legal entities covered, time limits, reveals, and the DPIA and employee notice references (AN-021, ADR 0029 IR8, [`insider/README.md`](insider/README.md)); the ninth is `lint`, the bank's own lint rules for its notebooks, flows and connector scripts, which only add to the KNOTS rules (AN-074, [`lint/README.md`](lint/README.md)). Every domain plugs into the same life cycle through one registry (`vibesoar_policy.config.domains`).

## `config/rbac/`

| File | What it holds |
| --- | --- |
| `roles.yaml` | per role the scope of each action, the per-type reads (GP-009), the risk ceilings, the portal types |
| `approvals.yaml` | approval steps per action risk class, per request type, routed approvals, JIT and downgrades |
| `activation.yaml` | role activation: default order, step-up, maximum durations, JIT auto-approval |
| `attributes.yaml` | teams and their IdP groups, the clearance claim, need-to-know topics |
| `tests/*.yaml` | the bank's access suite: named cases in the bank's words |

The four documents are **the shipped baseline, byte for byte** (`packages/policy/src/vibesoar_policy/config/baseline/rbac/`), which compiles to exactly the rules KNOTS ran before configuration (the golden snapshot `packages/policy/tests/golden/policy-2026-11.json`). A test proves the copy is identical (`packages/db/tests/test_demo_config_script.py`); `demo_config.py` refuses to commit anything else. The documents never name a person: who holds a role, is in a team or has a clearance stays in the IdP.

Guardrails G1 to G17 stay in code (`vibesoar_policy.config.guardrails`): no document can switch off deny by default, CID masking, four-eyes, the platform admin's lack of business data, the auditor's read-only role, canary items or the pipeline's own rights.

## The access suite (`config/rbac/tests/`)

78 cases in six suites, each with a `why`, translated from the policy's own tests. Each case names a synthetic person, an action, a synthetic work item and the expected decision (`allow`, `allow_masked` or `deny` with its reason code). Cases marked `pinned: true` (20) also guard a rollback: a version that fails one is never restored in one click.

| Suite | Cases | What it holds |
| --- | --- | --- |
| `soc-firewall-read` | 11 | GP-009: the SOC reads every firewall ticket, read only, within clearance; identity requests keep their trail |
| `staff-portal` | 13 | ADR 0012: requesters see only what names them; portal types; routed approvals; watches and mentions never grant (G11) |
| `four-eyes` | 23 | requests (data owner then team, two people, one rejection ends it), action runs by risk class, the blast radius, the risk ceiling |
| `client-data` | 10 | CID masked without clearance, revealed with clearance and work on the item or a per-ticket grant; auditors masked only |
| `canary-items` | 8 | G8: read only, only SOC leads and auditors |
| `admin-and-auditor` | 13 | G6: platform admins run the platform without business data; G7: auditors read and never act |

The suite runs at every sync, at every load in every process, and in CI:

```sh
make config-test   # baseline = golden, guardrail sweep, and config/rbac compiled with its suite
```

It passes on the baseline. A document without GP-009 (no `readByTicketType` for `analyst_l1`) fails with the named cases `l1-reads-any-fw-request` (pinned), `l1-watches-fw-request`, `l1-reads-any-fw-change`, `l1-reads-any-rule-recertification` and `l2-reads-confidential-with-clearance`.

Removing a case in a later version is refused (`access_case_removed`); changing an expectation is listed in the promotion gate and needs the owner approval.

## The demo (`make demo-config`, step `config` of `make demo-reset`)

1. `admin1` commits `config/rbac/*.yaml` (the baseline) and `config/README.md`, then a second commit with the access suite and the demo change C14 (`needToKnow.hr.grantedToTeams: [insider-risk]`). Fixed dates: the same flows repository gives the same commit SHAs.
2. The baseline becomes RBAC version 1 in PROD (`config.baseline_activated`, actor KNOTS), as on the API's first start.
3. `admin1` syncs: the change becomes version 2, validated (schema, guardrail sweep, access suite).
4. `admin1` deploys version 2 to TEST with its justification (C7: plain text, 20 to 2000 characters; the bank's change management is outside KNOTS, so no work item is raised or read): the shadow evaluation runs against PROD and the impact report is computed. `pfrei` (SOC lead, Insider Risk) asked for the change; the justification says so.

The owner approval by `sbrunner` (an `approver` in `ciso-office`) and the promotion by `admin2` happen live in the demo (CF-040). Afterwards `pfrei` sees `uebaHr` unmasked.

## `config/sla/` (FT-040, ADR 0017 CF-051)

The SLA policies: which clocks a new work item gets, and the vulnerability remediation days. Owner: the owner team of `VIBESOAR_CONFIG_OWNER_GROUP` (the CISO office until a SOC operations team exists, as ADR 0024 M1).

| File | What it holds |
| --- | --- |
| `policies.yaml` | per policy its targets: minutes, around the clock or working days (`businessHours: true`: Monday to Friday, Europe/Zurich, whole days); `pauseStates` (refused until clocks can pause, SLA6) |
| `assignments.yaml` | per ticket type and priority the policy a new work item gets; `null` is no SLA, written out (a missing priority is refused) |
| `vulnerability.yaml` | remediation days per host environment and service criticality (the strictest affected host decides, ADR 0013), and per severity when no host is known |
| `tests/*.yaml` | the bank's promises as **ceilings**: a shorter target passes, a longer one fails |

Version 1 is the shipped baseline (`packages/policy/src/vibesoar_policy/config/baseline/sla/`), byte for byte the values KNOTS ran before: the demo's `sla_policies` rows with the choice the ticket API made (`incident-*` for incidents, `request-*` for every other type, no policy for a critical request, as there was no `request-critical`), `VULNERABILITY_SLA_DAYS` and the severity days of the vulnerability decision. The golden snapshot `packages/policy/tests/golden/sla-2026-11.json` records it.

Guardrails in code (`vibesoar_policy.config.sla.guardrails`), each refusing with a reason code:

- **SLA1** every ticket type has a policy; a named policy exists and has its priority;
- **SLA2** every clock can be met by the workflow of each type it applies to;
- **SLA3** never longer than the regulatory clock: the assessment (`analyst-review`) of a critical or high incident runs around the clock and within 24 h, the earliest initial report of FINMA, ISG and DORA;
- **SLA4** a more urgent priority never has more time, nor fewer clocks;
- **SLA5** a more critical host, a production host or a higher severity never has more days;
- **SLA6** no pause states yet.

**A target can only be shortened without the owner's approval.** The impact report is the structural diff of what new work items get (type, priority and clock; every vulnerability day): a shorter target is `narrower`; a longer one, a removed clock, around the clock to working days or no SLA any more is `wider`, and the promotion gate then needs the owner approval. Nobody gains a permission, so the report lists no people, and there is no shadow evaluation (the gate waives it: an SLA version decides no access).

**A promotion applies to work items created after it; running clocks keep theirs.** A clock's due time is stored when the work item is created (`ticket_sla_clocks`) and was promised then; moving it later, earlier or later, would rewrite a commitment the requester and the reports already saw. A change of priority plans the open clocks again with the policy in force at that moment, as it always did.

**The table no longer decides once the domain is loaded.** Every API and worker process loads the PROD version like RBAC's (`config_runtime`, verified before it decides) and binds it for every request and job (`active_sla()`); the ticket API, the portal, detection, the vulnerability projection and the vulnerability days read it. `sla_policies` stays the reference of the ids work items name (its row is written when a loaded policy differs). **Migration path:** the baseline is activated on its own only when the installation's `sla_policies` rows decide exactly what it decides. Otherwise (other rows, or none) the activation is held and the table keeps deciding, until the installation runs `vs-config sla-export --out config/sla`, reviews and commits the documents, and runs `vs-config adopt --domain sla --commit <sha> --reason <text>` on the host: version 1 is then exactly its own values (refused otherwise), and every later change goes through the life cycle.

## `config/compliance/` (FT-050, ADR 0017 CF-052)

The reporting regimes (FINMA, Swiss ISG (BACS), DORA) and the control framework (NIS2 Article 21), one document each: `regime-<id>.yaml` and `framework-<id>.yaml`, in the formats of `packages/compliance/README.md`. Owner: the compliance officer's team. `tests/*.yaml` is the bank's compliance suite: 12 deadline cases with exact due times for fixed anchors (weekends, holidays, the end of summer time) and 10 control cases.

Version 1 is the shipped data of `vibesoar_compliance`, byte for byte (`packages/compliance/tests/test_compliance_golden.py` proves this copy identical and the compiled value equal to the golden snapshot written from today's file loader). Guardrails CMP1 to CMP5 stay in code. **Every change needs the owner approval**, a shorter deadline as much as a longer one. A promotion applies in full to reporting obligations whose work item is created after it; a running clock gets the earlier of its version's and the new version's due time, so it never moves later. Until the domain is loaded, or while an installation's own `VIBESOAR_COMPLIANCE_DATA_DIR` holds its baseline, the data directory decides as before.

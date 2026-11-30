# vibesoar-compliance

Control frameworks and reporting regimes as data (NFR-13), plus the pure functions that turn them into suggestions, reporting clocks and report drafts. The API module `vibesoar_api.compliance` serves them.

> **Decision support, not legal advice.** KNOTS suggests, computes and drafts. A person decides whether a regime applies, submits every report to the authority outside KNOTS and records the authority reference. KNOTS never submits automatically.

> **Compliance must validate the regime data before production use.** The files shipped in `src/vibesoar_compliance/data/` are a demo set written from the public texts listed in each file's `source`. Every file carries `validated: false` until compliance (and legal) have reviewed the criteria, the deadlines, the anchors, the calendar and the holidays against the current legal text and the bank's own interpretation, and set it to `true` in the bank's own copy of the data.

## Data

```
data/
  frameworks/nis2-art21.yaml     NIS2 Article 21(2) (a) to (j), mapped to capabilities
  regimes/finma.yaml             FINMA Guidance 05/2020: initial 24 h, full report 72 h after discovery
  regimes/ch-isg.yaml            Swiss ISG (BACS): report 24 h after discovery, completion 14 days after the report
  regimes/dora.yaml              DORA (EU subsidiary): initial 4 h after classification and at most 24 h after
                                 awareness, intermediate 72 h after the initial, final 1 month after the latest
                                 intermediate; weekend and holiday extension to noon of the next business day
```

Until the `compliance` configuration domain is loaded (below), the API reads `VIBESOAR_COMPLIANCE_DATA_DIR` (same layout) and falls back to the shipped data; each file is reloaded on its next use after it changes. Once the domain is loaded, the version in PROD decides and the directory no longer does: a deadline changes only through the life cycle, with the compliance officer's approval. A file name must equal the id inside it.

### Regime file

| Key | Meaning |
|---|---|
| `schemaVersion` | `1` |
| `validated` | `true` only after compliance signed off this file |
| `source`, `channel`, `notes` | Legal source, where a person submits, and per rule how the data reads the legal text |
| `ticketTypes` | Ticket types the regime applies to, for example `[incident]` |
| `calendar` | `timezone`, `weekendDays` (ISO, 6 = Saturday), `holidays` (dates), `extendUntil` (quoted `"12:00"`, or absent to keep the time of day) |
| `criteriaSignals` | Per criterion a rule over signals (`allOf`, `anyOf`, `atLeast: {count, of}`). Criteria without a rule are always left to the person |
| `suggestApplies` | A rule over criteria; default: any criterion met |
| `statutoryCeilings` | Per rule, the longest time its legal source allows, as an offset (`{anchor, amount, unit}`), for example GDPR Art. 33(1)'s `{ anchor: discovered, amount: 72, unit: hours }`. Optional; left out of the stored value when empty (CMP7) |
| `regime` | The contract model `ReportingRegime` (`id`, `name`, `authority`, `criteria`, `deadlines`). A deadline rule has a `kind`: `statutory` (the default, the law's number) or `target` (the bank's reading of "as quickly as possible" or "without undue delay", ADR 0028 PD5); the UI labels them "legal deadline" and "bank target" |

A deadline rule is the **earliest** of its offsets whose anchor is known. Anchors: `discovered` (ticket `discovered_at`, else its creation time), `classified` (the first decision that the regime applies) and `previous_submission` (the latest submission of `submissionRef`). Hours are exact; days and months are calendar steps in the calendar's time zone. `extendOverWeekends: true` moves a due time on a weekend day or holiday to the next business day.

Signals (`Signal`): `incident`, `priority_high`, `priority_critical`, `malware_executed`, `c2_communication`, `credential_theft`, `phishing`, `vulnerability_exploited`, `critical_asset_affected` (entity `critical: true` or `criticality: high|critical`), `cid_affected`, `eu_entity_affected` (entity `jurisdiction: eu`), `contained`. Each comes with evidence links (entity or ticket ids). Entities classified `cid` never appear in evidence.

Breach signals (`vibesoar_contracts.breaches.BreachSignal`, ADR 0028 PD2), only on a `data_breach` ticket and only from its assessment, never from the graph: `controller_ch`, `controller_eu` (the controller's jurisdiction), `personal_data_affected` (a data category assessed), `sensitive_data_affected` (`special_category`, `health`, `criminal_proceedings` or `social_assistance` always, plus what the `privacy` version marks), `risk_present` (confirmed rating `risk` or `high`), `risk_high` (`high`) and `subject_information_needed` (`yes`). `signals.breach_signals` reads them from `BreachFacts` (`TicketFacts.breach`, filled by the breach module); their evidence is the ticket itself, never a category or a count.

### Framework file

`schemaVersion`, `validated`, `source`, `references` (legal reference per control), `evidenceQueries` (`id`, `title`, `ticketTypes`, `states`, `windowDays`) and `framework`, the contract model `ControlFramework`. Every control in scope needs at least one capability, and every evidence query it names must be defined. FINMA operational resilience (Circular 2023/1) or the DORA ICT risk framework are further files in the same folder and format.

Invalid data rejects the whole catalog (`CatalogError` naming the file and field), and the API answers `500 internal` until it is fixed: there is no silent fallback to older data.

## Configuration domain `compliance` (FT-050, ADR 0017 CF-052)

Regimes and frameworks are versioned content: `config/compliance/` in the content repository, with the life cycle every domain has (sync, deploy to TEST with a justification, impact report, owner approval bound to the hashes, four-eyes promotion, degraded, bounded rollback, break-glass, loading with verification in every process, evidence). The code is `vibesoar_compliance.config`; the registry `vibesoar_policy.config.domains` lists `ComplianceSpec`.

| Document | What it holds |
| --- | --- |
| `regime-<id>.yaml` | one regime, in the regime file format above (`regime-finma`, `regime-ch-isg`, `regime-dora`) |
| `framework-<id>.yaml` | one control framework, in the framework file format above (`framework-nis2-art21`) |
| `tests/*.yaml` | the bank's compliance suite: exact due times for fixed anchors per deadline, and the capabilities and evidence of each control |

A new regime is a new document, not a release (NFR-13). The documents are read with the pipeline's safe reader (no anchors, aliases, tags or YAML 1.1 surprises) and validated strictly: camelCase keys only, unknown keys and quoted numbers refused, every refusal with its schema path and reason code.

**Version 1 is today's data, byte for byte.** The baseline documents are the files of `data/`, the demo content `config/compliance/` is a byte-identical copy, and the compiled value equals the golden snapshot `tests/golden/compliance-2026-11.snapshot`, which was written from the file loader (`load_catalog()`). The tests prove that both give every regime, deadline, calendar, criterion and control unchanged, and the same due time for every rule over a grid of anchors (`tests/test_compliance_golden.py`). An installation whose `VIBESOAR_COMPLIANCE_DATA_DIR` decides anything else holds the baseline (`legacy_values_differ`): its own files keep deciding until it adopts them.

**Guardrails in code** (`vibesoar_compliance.config.guardrails`), each refusing with a reason code:

- **CMP1** ids are unique (rules, criteria, controls, evidence queries); a document's id is its name;
- **CMP2** every deadline runs from awareness: a `discovered` offset, or a submission of an earlier rule that has one; a clock never waits for a person's classification alone;
- **CMP3** an offset is at most a year;
- **CMP4** at least one regime applies to incidents;
- **CMP5** every control in scope maps to a capability, and every evidence query it names exists;
- **CMP6** a regime for `data_breach` tickets has a deadline from `discovered` (`discovered_deadline_missing`);
- **CMP7** a statutory rule is never longer than its legal source allows (`statutory_over_ceiling`): a rule with a ceiling in `statutoryCeilings` has an offset from the ceiling's anchor no longer than it and no weekend extension; every statutory rule of a `data_breach` regime states its ceiling and names its source in `notes` (`statutory_ceiling_missing`, `statutory_source_missing`); the ceiling code knows, GDPR Art. 33(1)'s 72 hours for `gdpr-art33`'s `notification`, is never widened, relabelled `target` or dropped while the regime is there;
- **CMP8** a `target` rule is never longer than 30 days (720 hours or 30 days, never months: `target_too_long`);
- **CMP9** a rule a breach notice meets (`satisfiedByNotice`, AN-051) is a `target` (`notice_rule_statutory`: a notice never meets a legal deadline, whose late submission needs its reasons) of a regime whose `ticketTypes` are `data_breach` alone (`notice_rule_not_breach`: only a breach has notices).

**Every change needs the owner approval** (the compliance officer's team; `VIBESOAR_CONFIG_OWNER_GROUP` until the pipeline names an owner per domain), a shorter deadline as much as a longer one: the documents are the bank's reading of the law. The impact report is the structural diff (deadlines with their offsets, `narrower` for an earlier due time and `wider` for a later one; a rule's `kind` and its `satisfiedByNotice`, set `wider` and cleared `narrower`; regimes, criteria, calendars and the `validated` sign-off; controls and their capabilities), with enums, numbers and short hashes only. There is no shadow evaluation and no people list: a compliance version decides no access. The suite's deadline cases are exact, so a deadline change also changes a case, which needs the owner approval too (CF-T4).

**Running clocks** (`vibesoar_compliance.config.in_flight`). An obligation starts when its work item is created. A promotion applies in full to obligations that start after it; for one that started under an earlier version, each deadline is the **earlier** of the two versions' due times. A longer deadline therefore never moves a running clock later, and a correction to less time (the data read the law wrongly) applies at once: unlike an SLA, a reporting deadline is the authority's, not a promise the bank made. This is ADR 0017's rule for approvals in flight ("the stricter of both").

## Configuration domain `privacy` (AN-012, ADR 0028 PD6)

Personal-data breach handling as versioned content: `config/privacy/breach.yaml` ([`config/privacy/README.md`](../../config/privacy/README.md)) with the life cycle every domain has. The code is `vibesoar_compliance.privacy`; the registry `vibesoar_policy.config.domains` lists `PrivacySpec`. Version 1 is the shipped baseline (`privacy/baseline/breach.yaml`, golden snapshot `tests/golden/privacy-2026-11.snapshot`), a demo example with `validated: false`.

> **Decision support, not legal advice.** The method suggests a rating; a person sets it, and a rating below the suggestion is part of what the DPO signs off (ADR 0028 PD2, PD3).

| Module | What it does |
| --- | --- |
| `schema`, `compiler`, `compiled` | the strict document model, the safe reader, `compile_privacy`, `load_compiled` (G16), `compile_baseline` |
| `guardrails` | PRV1 to PRV6 on every compile and load (reason codes in `config/privacy/README.md`) |
| `method` | what a version decides: `controller`, `as_contract` (`BreachController`), `dpo_team_ids`, `suggest_rating` (floors raise the severity, then the matrix; `inputs` name the cell and the floors applied), `breach_signals`, `classification_for` (`cid` for client-identifying data), `missing_sections`, `unknown_entries` |
| `suite` | the bank's suite: rating, controller (signals, or DPO team and jurisdiction) and template cases |
| `impact` | the structural diff: a floor removed is `wider` |
| `active` | `active_privacy()` and `use_privacy()`: `None` means nothing decides (the breach routes answer 503) |

**Owner:** `VIBESOAR_CONFIG_OWNER_GROUP` (`ciso-office`, role `approver`), by the user's decision (ADR 0028 Q6). The DPO has no veto on the method: ADR 0017's gate takes one owner approval, and the guardrails hold whatever it approves. Every change needs the owner approval.

```python
from vibesoar_compliance.privacy import method
from vibesoar_compliance.privacy.active import active_privacy

privacy = active_privacy()  # bound per request by the configuration runtime
suggestion = method.suggest_rating(privacy, likelihood, severity, content.data_categories)
signals = method.breach_signals(
    privacy, controller_id, data_categories=..., risk_rating=..., subject_information=...
)
```

## The privacy family: data-protection regimes (AN-011, ADR 0028 PD5)

Three regime documents for `data_breach` tickets, `validated: false`, in `config/compliance/demo-v2/` as **demo version 2** of the domain (the demo reset commits them over version 1 with the suite `demo-v2/tests/privacy-clocks.yaml` and promotes them with the compliance owner's approval, `scripts/demo_config.py`). Version 1 and the golden snapshot stay byte for byte: the shipped `data/` has no privacy regime.

| Regime | Authority | Suggested when | Deadlines |
| --- | --- | --- | --- |
| `fadp-art24` | FDPIC | `controller_ch` and `risk_high` | `report`: target, 72 h after `discovered` (ADR 0028 Q2 A); `follow_up`: target, 14 days after `report`; `subjects`: target, 72 h after `classified` and at most 144 h after `discovered` |
| `gdpr-art33` | the subsidiary's lead authority (CNPD in the demo) | `controller_eu` and `risk_present` | `notification`: **statutory**, 72 h after `discovered`, ceiling 72 h; `follow_up`: target, 14 days after `notification` |
| `gdpr-art34` | the data subjects | `controller_eu`, `risk_high` and `subject_information_needed` | `communication`: target, 72 h after `classified` and at most 144 h after `discovered` |

Each rule's `notes` quote ADR 0028's reading of the law and its source. The 144-hour bound on informing the data subjects is this data's choice, not the ADR's: CMP2 and CMP6 require every clock to run from awareness, and 144 h is the authority's 72 h plus the 72 h after the decision, so a clock never waits for a person's decision alone. The FADP `subjects` rule applies only when informing the data subjects is needed; when it is not, the person records the dispensation in the assessment and the breach's closure check counts it (AN-013).

Submissions to these regimes are checked by `vibesoar_api.compliance` (its README): an approved draft for the rule (`409 draft_not_approved`), and for a late `statutory` rule the reasons for the delay (`422 delay_reason_required`, GDPR Art. 33(1); since AN-051 for every regime).

### Demo version 3: the clocks a notice meets, as data (AN-051)

`DeadlineRule.satisfiedByNotice` (default `false`, left out of the compiled value when false, so version 1, demo version 2 and the golden snapshot compile byte for byte as before, with the same hashes) marks a clock that a breach notice approved under four-eyes and recorded as sent meets, and so does the documented dispensation (`vibesoar_api.compliance.service.met_by_notice`; it replaced the code list `NOTICE_RULES` of `vibesoar_api.breaches.workflow`). `config/compliance/demo-v3/` holds demo version 2's `regime-fadp-art24.yaml` and `regime-gdpr-art34.yaml` with the flag on `subjects` and `communication`: **demo version 3**, committed on top of demo version 2 and promoted through the same steps (deploy to TEST with a justification, the owner's approval bound to the hashes, promotion by another person; `scripts/demo_config.py`). Demo version 2 is never edited: a version in PROD stays the content it was approved as.

**Under a version without the flag** (demo version 2, or a bank's own version from before), no clock is met by a notice: closing a breach whose notice is sent, or whose dispensation is documented, is refused with `deadline_open` until a version with the flag is promoted (stricter, `apps/api/tests/breaches/test_notice_clocks.py`; `docs/runbook.md`, the upgrade step). For a running clock both versions must mark the rule (the stricter, as for `kind`).

## Python API

```python
from vibesoar_compliance import (
    Anchors,
    CatalogCache,
    compute_deadlines,
    suggest,
    decide,
    build_draft,
)

catalog = CatalogCache().get()
finma = catalog.regimes["finma"]
compute_deadlines(finma, Anchors(discovered_at=discovered))  # [ComputedDeadline, ...]
suggest(finma, facts)  # AssessmentSuggestion with evidence
build_draft(finma, "initial", facts, assessment, deadline, classified_at=None)  # ReportDraft
```

`TicketFacts` is built by the API from the ticket, its entity graph (only what the caller may see), context sections and action runs, and on a `data_breach` ticket `BreachFacts` (the controller, the current assessment revision and the categories the `privacy` version marks sensitive). `compute_deadlines` gives every deadline its rule's `kind`; a running clock stays `statutory` when either version says so (`in_flight`).

## Drafts and CID

Drafts contain indicators of compromise, affected systems, root cause, measures taken and planned, and open points for the reporting officer. Client identifying data is removed by default, in three layers: only allow-listed facts are written (people appear as a count with their department); entities classified `cid` are skipped and on `cid` tickets the title and rationale are left out; finally every name, login and address of a user or CID entity in the graph, and every e-mail address that is not an indicator, is replaced by `[removed]`. The contract has no option to keep CID, so `cidRemoved` is always `true`.

## Tests

`uv run pytest packages/compliance`. `tests/data/sec-inc-48213.json` is the fictional SEC-INC-48213 graph (a subset of `vs-sim scenario sec-inc-48213`) plus one CID entity; the API tests seed it too.

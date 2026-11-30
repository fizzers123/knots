# Flows

> **Legacy since NB-060.** The flows of this folder are the Silver, Decide and Enrich notebooks of [`capabilities/`](../capabilities/README.md) (NB-030, NB-033): each continues its flow's id and history. This folder stays until NB-090 for the legacy flow tests, `make flows-scenarios` and the proofs that each notebook equals its flow; the demo reset no longer commits it. Write a new notebook in its capability folder.

Jupyter notebooks for the data flow of KNOTS ([ADR 0011](../docs/adr/0011-jupyter-notebook-flows-for-the-data-flow.md)). One folder per flow: `flow.ipynb` and `test_flow.py`. The SDK is [`knots`](../packages/knots-sdk/README.md).

| Flow | Stage | Source | Replaces |
|---|---|---|---|
| `sentinel` | normalise | Microsoft Sentinel | `normalisers/sentinel.py` |
| `defender-xdr` | normalise | Microsoft Defender XDR | `normalisers/defender_xdr.py` |
| `defender-office` | normalise | Defender for Office 365 | `normalisers/defender_office.py` |
| `entra-id-protection` | normalise | Entra ID Protection | `normalisers/entra_protection.py` |
| `fortianalyzer` | normalise | FortiAnalyzer | `normalisers/fortianalyzer.py` |
| `dlp-gateway` | normalise | DLP gateway | `normalisers/dlp_gateway.py` |
| `report-phishing` | normalise | "Report phishing" mailbox | `normalisers/report_phishing.py` |
| `portal` | normalise | staff portal | `normalisers/portal.py` |
| `cmdb-service-context` | enrich | ServiceNow CMDB (synced inventory) | `EnrichmentService._link_services` |
| `simple-sample-score` | score (decision point `sample_score`) | KNOTS data (a user and its sign-in context) | the sample of KNOTS Simple; its KNOTS default is `decisions.sample_default` |
| `simple-phishing-triage` | triage (decision point `phishing_triage`) | KNOTS data (a reported mail: authentication results, sender reputation, links, attachments, sandbox verdict, campaign) | KNOTS Simple Phishing Triage; fail closed (`unknown`) without it ([README](simple-phishing-triage/README.md)) |
| `simple-ueba` | score (decision point `ueba_user_risk`) | KNOTS data (a user's activity and peer baselines) | KNOTS Simple UEBA's score; its KNOTS default is `vibesoar_worker.ueba.rules` ([README](simple-ueba/README.md)) |
| `simple-detection` | detect (decision point `detection_rules`) | KNOTS data (the events of the rules' log sources) | the built-in Sigma-style rules of `detection/sigma.py`; they stay the KNOTS default ([README](simple-detection/README.md)) |
| `simple-sod` | assess (decision point `identity_sod`, fail closed) | KNOTS data (a portal access request and the person's holdings) | the SoD check of `vibesoar_api.portal` (KNOTS Simple Identity Governance, [README](simple-sod/README.md)) |
| `simple-jml` | assess (decision point `identity_jml`, fail closed) | KNOTS data (a joiner, mover or leaver, its role templates and holdings) | the proposal of a JML work item; nothing is granted by it ([README](simple-jml/README.md)) |
| `simple-vuln-priority` | assess (decision point `vulnerability_priority`) | KNOTS data (a vulnerability work item, its CVSS, KEV flag and hosts) | the SLA rule of `vibesoar_policy.sla`, which stays its KNOTS default ([README](simple-vuln-priority/README.md)) |

**KNOTS Simple flows** ([ADR 0016](../docs/adr/0016-knots-simple-capabilities-and-decision-flows.md)) are decision flows: `metadata.knots` names `stage` (`detect`, `score`, `assess`, `triage`) and `decisionPoint`, there is no `sourceId`, and the batch is the decision inputs KNOTS builds. `simple-sample-score` is the template: weights and the review threshold in the parameters cell, `knots.emit_score` with explained factors, a unit test, two scenarios with different outcomes (`decisionInputs`, `expect.decisions`) and a decision canary. Customers change the parameters or the logic; their scenarios prove what the change does.

Each source flow gives the same outcome as the Python normaliser for every item (`apps/worker/tests/flow_runs/test_equivalence.py`), so the sources dashboard shows the same numbers. The Python normalisers stay as the fallback for a source whose flow is not enabled and promoted.

## Adding or changing a flow

Platform admins write flows, on synthetic data only; analysts do not (segregation of duties). The authoring environment is a local JupyterLab container ([`infra/notebooks/`](../infra/notebooks/README.md), [runbook section 12](../docs/runbook.md#12-flows-authoring-and-the-demo-repository)).

1. **Start JupyterLab:** `make notebooks` prints a `127.0.0.1` URL with a fresh token. It opens the template flow (`template/example-flow/`, based on `defender-xdr`, with notes); `flows/` is your checkout's folder, read-write.
2. **Write** `flows/<id>/flow.ipynb` (copy the template folder; `<id>` lower case with dashes). `metadata.knots`: `name`, `stage`, `sourceId`, `description`, and `maxClassification` if its lookups need more than `internal`. A cell tagged `parameters` with JSON literals only. Imports: the SDK, Pydantic and pure standard library modules only; no magics, no shell escapes. Stage and source are fixed once KNOTS has registered the flow.
3. **Try it:** run the cells. In the container `knots.batch()` returns the synthetic sample of the flow's source (`samples/<sourceId>.json`, the batch the TEST pipeline gives it), and `knots_sample` in a scratch cell shows what was emitted. Remove scratch cells before committing: they would be uncovered lines. Notebooks are saved without outputs.
4. **Test it:** `flows/<id>/test_flow.py`, pytest on synthetic items through `knots.testing`, must reach every line of every code cell. In a JupyterLab terminal: `flow-test <id>` (in process). On the host: `make flow-test NAME=<id>`, the same measurement in the flow sandbox, like the sync and CI:

   ```
   $ make flow-test NAME=defender-xdr
   ok   defender-xdr: tests 4, failed 0, coverage 100.00 %
   ```

   Below 100 % it lists `uncovered cell <n>: line <m>`. The gate is a passing test at 100 %; `# pragma: no cover` does not count.
5. **Test its effects:** `flows/<id>/scenarios/*.yaml`, with payloads in `scenarios/payloads/`, describe raw product events and what must come out: signals, a work item (or none), context sections and automation runs. Write at least one positive story and one negative or edge case. `make flows-scenarios` runs every scenario through the real intake, correlation and enrichment against a scratch database; a failure names the expectation and the field, never a value. The format is described in the [worker's flow README](../apps/worker/src/vibesoar_worker/flows/README.md).
6. **Commit** on the host as `<login>@privatbank.example` (your KNOTS login; commits by other addresses are not registered). `make check` and the CI job `flows:test` run every flow's test.
7. **Deploy to TEST** in KNOTS (`/admin/flows`): sync, then deploy the version. Its test runs again in the sandbox, and it runs on the TEST pipeline's synthetic batch; the last TEST run must succeed without rejections. Start its **scenario runs** for that commit, and, if a version is already in PROD, a **shadow run**: the candidate sees PROD's batches without effects and reports how many records are the same, changed (with the field names), new or missing.
8. **Promotion by another admin:** a platform admin who neither committed to the flow since the version in PROD nor deployed this version reviews the diff, the test, the scenario results and the shadow comparison, confirms the hashes and promotes it to PROD. Promotion is refused while a scenario of that commit is missing or failed, or while fewer than 3 shadow batches have been reviewed (waived for a flow's first promotion). Then enable the flow. Canaries check it in PROD every 15 minutes and right after the promotion; a failing canary marks the version degraded and offers rollback.

A flow has no network, no secrets and no actions; it reads its batch and emits records through the SDK only. Notebooks and tests are linted and formatted with ruff (`flows/ruff.toml`).

## The demo repository

The demo reads its content from a git repository of its own, `var/flows-repo/` (git-ignored), not from this checkout. Since NB-060 the reset's step `capabilities` (`make demo-capabilities`; `make demo-flows` is an alias) commits `capabilities/` there as `admin1`, not this folder, and the stack reads it from its content repository volume (runbook sections 12 and 18).

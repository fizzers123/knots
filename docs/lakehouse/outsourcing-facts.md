# The lakehouse backend: facts for the bank's outsourcing assessment

This page is for the bank's outsourcing, legal, compliance and security functions, and for its audit firm. It covers storing a copy of KNOTS' Bronze and Silver data on Azure Databricks, the optional layer backend of [ADR 0019](../adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md) (LAYERS L10 to L14).

KNOTS states the facts it controls and the facts the reference Terraform sets ([`infra/lakehouse/databricks/`](../../infra/lakehouse/databricks/README.md)). It lists the questions only the bank can answer. **The assessment itself is the bank's.** It is recorded in the bank's change management, named in the justification of the activation, and confirmed explicitly for the activation (`BackendActivate.outsourcingAssessmentConfirmed`; without it the activation is refused with `outsourcing_assessment_missing`, LAYERS L14 and BD-001).

The regulatory frames named here:

- FINMA Circular 2018/3 "Outsourcing";
- FINMA Circular 2023/1 "Operational risks and resilience", including the principles for client identifying data;
- Art. 47 of the Banking Act (banking secrecy);
- the revised Federal Act on Data Protection;
- for the EU subsidiary, DORA (Regulation (EU) 2022/2554) Art. 28 to 30.

The bank's legal function decides how each one applies.

## 1. What is outsourced, and what is not

| | |
| --- | --- |
| **The service** | Storage of, and queries over, an **analytical copy**: Bronze (the raw items as connectors fetched them) and the Silver history (signals and daily entity snapshots beyond KNOTS' local retention), for the bank's own hunting, baselines and long retention |
| **Not outsourced** | Detection, correlation, response actions, approvals, work items, the audit trail, compliance and reporting (Gold), every flow's execution (LAYERS L10, LG1 to LG4). The operational working set stays in the bank's PostgreSQL |
| **Dependency** | None for operations. KNOTS writes Bronze locally in the intake's transaction and ships a copy asynchronously (LG3). Nothing operational ever reads the lakehouse |
| **Optional** | The backend is off by default. The default and air-gapped images contain no lakehouse code (L11) |

Whether the bank treats this as a significant outsourcing under FINMA Circular 2018/3, and whether it supports a critical or important function under DORA, is the bank's classification (section 9). The design is built so that no critical function depends on it.

## 2. What data

**Bronze**, table `bronze.events`, holds exactly the export schema in code (`vibesoar_layers.export.BronzeExportRow`, LG8). Nothing else can leave. The conformance case `field_allowlist` proves it for every request of a run.

| Columns | Content |
| --- | --- |
| `id`, `source_id`, `connector_version`, `request_name`, `event_kind` | Identifiers of the item and the connector that fetched it |
| `occurred_at`, `received_at`, `received_date`, `seal_hour` | Times |
| `entity_ids` | Resolved entity ids (users, devices, IP addresses, domains, files, ...) |
| `payload`, `payload_sha256` | The item as the product delivered it (security telemetry: alerts, sign-ins, proxy and mail events), and its hash. A payload dropped by the local budget ships as `null` |
| `classification`, `testing`, `outcome`, `reason`, `flow_id`, `flow_version` | Its classification, whether it is a canary, and what KNOTS made of it |

**Silver history** comes in two tables:

- `silver.signals`: signals with source, kind, severity, title, times, entity ids, disposition and classification. They carry **no work item id**, because Gold stays home;
- `silver.entities_daily`: a daily snapshot of entity ids, kinds and non-restricted attributes. Restricted attributes, such as HR data for UEBA, are never included.

**The cap.** Only rows classified `internal` or `confidential` leave. The cap of an external backend can never be above `confidential`: the code refuses it (`cap_too_high`). **No client identifying data (CID) leaves in v1** (LAYERS L12):

- sources whose ceiling is `cid` stay in the built-in store only;
- the adapter refuses a `cid` row before any network call (`classification_cap`);
- the conformance case `classification_cap` proves both.

**Personal data remains.** Security telemetry identifies employees: user ids, devices, sign-ins, mail metadata. It can identify third parties too, such as senders and IP addresses. It is `internal` or `confidential`, not CID. The bank's data protection assessment must cover it (section 9).

**Never shipped:**

- work items and their activity;
- approvals, action runs and access sessions;
- provenance and decisions;
- reporting obligations and submissions;
- the audit trail and the outbox;
- credentials of any kind.

## 3. Where

| | Reference setting | Evidence |
| --- | --- | --- |
| **Region** | Azure **Switzerland North** only; any other value is refused by the Terraform validation | `variables.tf` (`location`) |
| **Storage** | ADLS Gen2 in Switzerland North, **ZRS** (three zones) or **GRS** paired with **Switzerland West**: every copy stays in Switzerland | `variables.tf` (`storage_replication`), `storage.tf` |
| **Keys** | Customer-managed keys from the bank's **Key Vault Managed HSM** in Switzerland, for the catalog storage, the workspace's managed services, its managed disks and its root storage | `storage.tf`, `workspace.tf` |
| **Network** | VNet injection, no public IPs on any node, Private Link for the front end and back end, public network access off, storage reachable by private endpoint only, every compute route through the bank's egress firewall, IP access lists | `network.tf`, `workspace.tf`, `settings.tf` |
| **Compute** | Classic job clusters and a classic SQL warehouse in the bank's VNet. No serverless compute | `compute.tf`, `jobs.tf` |
| **Control plane** | Operated by Databricks on Azure for the region. It holds workspace metadata: job and cluster definitions, Unity Catalog metadata (table names, grants), query history and the audit logs before delivery. Its location and the location of support access **must be confirmed contractually** (section 9) | |

With a customer-managed key, the provider stores only ciphertext at rest, and the bank can revoke the key. While data is processed (a query, a job), it is decrypted in memory on compute that runs in the bank's subscription but is managed by the provider. The key does not protect against that.

## 4. Who can access

| Who | Access | Set by |
| --- | --- | --- |
| `sp-knots-shipper-<env>`, KNOTS' only identity | Uploads to the landing volume, and reads `bronze.events` and the Silver tables for replay and reconciliation. **No `MODIFY`**: KNOTS cannot alter or delete what it shipped | `grants.json`, equal to `vibesoar_layers.conformance.grants` (a test compares them) |
| `sp-knots-ingest-<env>`, the run-as identity of the load job | Reads the volume, appends to the tables | idem |
| `sp-knots-retention-<env>`, the run-as identity of retention and optimise | `DELETE`, `VACUUM`, `OPTIMIZE` | idem |
| The owners group (`knots-lakehouse-owners`) | Owns catalogs, schemas, tables and the volume. Manages the warehouse and the jobs | `owners_group` |
| People (analysts, hunters) | **No grants** by default. Optional views without payloads, filtered and masked by classification, granted only if the bank decides to | `sql/hunting_views.sql` |
| Workspace and account admins of the bank | Administer the workspace. They form a group of administrators outside KNOTS' four-eyes and outside its audit chain (ADR 0019 section 6.3). Restricted from creating tokens for, or running jobs as, principals they do not own | `settings.tf` |
| The provider (Databricks, Microsoft) | Operations and support access to the control plane and managed resources: **to be confirmed contractually** (section 9) | the contracts |

Every principal uses OAuth. The shipper's secret is held only in the KNOTS secrets provider (NFR-08), or replaced by workload identity federation. Personal access tokens are disabled for the workspace. No secret passes through Terraform or its state.

## 5. How KNOTS monitors it

| Control | What it shows | Frequency |
| --- | --- | --- |
| **Conformance report** | A signed report (the deployment's conformance report key `VIBESOAR_LAYERS_REPORT_KEY_REF`, a secret of its own, never the audit checkpoint key of ADR 0006) for exactly the adapter version and configuration hash. It covers every case of ADR 0019 section 5.3: idempotent shipping, read-back hashes, the cap, the field allowlist, effective purge, linked rows not shipped twice, a bounded outage, canary marking, no values in logs, egress only to the instance. No activation without it (LG11) | Before activation; again after any change of version or configuration |
| **Reconciliation** | For each sealed hour and source, the lakehouse's count and hash must equal KNOTS' local seal. A mismatch writes `layers.reconciliation_mismatch` and raises an alert. This is how KNOTS notices rows altered, lost or added on the lakehouse side | Hourly |
| **Canary** | The step `bronze_shipped`: the canary's item must arrive within the ship interval plus 2 minutes. A failure marks the backend `degraded`, never a flow | Every 15 minutes |
| **Purge check** | `vs-layers conformance --case purge_effective`: a row older than the retention must be gone | Monthly |
| **Gaps** | A row purged locally before it was shipped is counted and listed (`layers.gap_recorded`) | Continuous |
| **Platform → Pipeline** | Shipping lag, counts per source and day, gaps, reconciliation, the report | Continuous |
| **KNOTS audit trail** | Every KNOTS step (activation, deactivation, owner approval, report upload, ship, read, decommission) is a hash-chained audit record (NFR-06) | Every step |
| **The bank's SIEM** | Reads and changes on the lakehouse side (workspace diagnostic logs, `system.access.audit`, the storage audit log). These go to the SIEM, not to KNOTS' chain | Continuous |

## 6. What happens in an outage

Nothing operational stops. If the workspace, its network or the provider is down:

- the intake, detection, correlation, work items, actions, approvals and reporting run unchanged, with the same 5 s path (LG3, ADR 0019 section 6.4);
- the rows wait locally (the spool) up to their local retention (14 days by default). A row purged before it was shipped is a counted gap, never a silent loss;
- the canary marks the backend `degraded` on Platform → Pipeline.

The reporting clocks keep running on local data: BACS within 24 hours (Swiss ISG), FINMA, and DORA major incident reporting for the subsidiary. The clocks, assessments, submissions and their evidence (`bronze_evidence`) are local. A lakehouse outage or an exit never stops a report. FINMA Circular 2023/1 expects critical operations to continue through ICT disruptions; the lakehouse is outside the critical path by construction.

What is lost during an outage: hunting over the lakehouse history (LY-032), and replay beyond the local retention.

## 7. The exit

1. **Deactivate** the backend in KNOTS: one audited step, by any `platform_admin`, effective at once. KNOTS runs unchanged, because no operational store ever moved.
2. **Decommission:** `vs-layers decommission --backend databricks` purges up to now. It records the final `DELETE` and `VACUUM` statements and the count of rows still held (0 is the evidence) as one `layers.decommissioned` audit record.
3. **Keep or delete.** The copy is the bank's: Delta (Parquet plus a JSON log), an open format. The bank can keep it, export it or delete it (`terraform destroy`). Clones or exports made by the bank's own users are the bank's to track (runbook).

**Lock-in is low.** KNOTS uses no Databricks-only feature: two REST APIs (Files, Statement Execution) and standard SQL. The cost of exit is the history beyond KNOTS' local retention, which the bank can keep as Parquet.

## 8. The regulatory points and where the design answers them

| Point | Fact | Evidence | Still the bank's |
| --- | --- | --- | --- |
| Inventory and responsibility (FINMA 2018/3; DORA Art. 28(3) register) | One provider, one function: an analytical copy. The activation record names the backend, the instance, the cap, the approvers and the justification | KNOTS audit trail, Platform → Pipeline | The inventory or register entry |
| Selection, instruction and monitoring of the provider | Conformance report, reconciliation, canary, purge check, SIEM logs | Section 5 | Provider due diligence; monitoring of the provider's own reports |
| Security and confidentiality (Art. 47 BankA, CID principles) | No CID; cap `confidential`; field allowlist; customer-managed keys; private networking; least-privilege principals; no people's grants by default | Sections 2 to 4, conformance cases | The bank's security assessment and acceptance of the residual risk (data in use, provider admins) |
| Data protection (revised FADP; GDPR for the subsidiary) | Personal data of employees and third parties in telemetry; storage in Switzerland | Section 2 | Processor agreement, purpose and proportionality, information duties, retention (`bronze_retention_days`, `silver_retention_days`) |
| Audit, information and inspection rights (FINMA 2018/3; DORA Art. 30) | KNOTS' side is fully audited and exportable | The audit trail export (`vs-audit export`) | Contractual rights for the bank, its audit firm and FINMA, at the provider and its subcontractors |
| Business continuity, resilience (FINMA 2023/1; DORA Art. 28) | No operational dependency; a bounded spool; counted gaps | Section 6, the `outage_bounded` case | The bank's BCM entry |
| Exit (FINMA 2018/3; DORA Art. 28(8)) | A tested, one-step deactivation; decommission evidence; an open format | Section 7 | The documented exit plan and its test |
| Concentration (DORA Art. 29) | One more service on the same cloud provider | | The bank's concentration assessment |
| Contract (DORA Art. 30) | | | The provisions themselves |

## 9. Questions the bank must answer itself

KNOTS cannot answer these. The answers go into the bank's assessment, which the activation's justification names.

1. **Audit and inspection rights.** Do the contracts with Microsoft and Databricks give the bank, its audit firm and FINMA (and, for the subsidiary, its EU supervisor) unrestricted rights to information, audit and inspection, including at subcontractors? On site where needed? Are pooled audits and certifications acceptable as a supplement?
2. **Sub-outsourcing.** Which subcontractors of Databricks and Microsoft take part in operating or supporting the service, and from which countries? How is the bank informed of changes? Can it object or terminate?
3. **The control plane's location.** Where are the Azure Databricks control plane, its metadata, its logs and its backups for a Switzerland North workspace? Does any of it, or any support access, leave Switzerland? Under which safeguards?
4. **Provider support access.** Who at the provider can access the workspace, its managed resources or the data, under what approval, with what logging to the bank? Is there a customer approval step for support access?
5. **Concentration.** Does the group already depend on Microsoft Azure, or on Databricks, for other services (productivity, identity, other analytics)? What does one more service do to the group's concentration risk (DORA Art. 29)?
6. **The DORA register entry** of the subsidiary (Art. 28(3)). Which entity uses the service, the provider and its identifiers, the function supported and its criticality, the data, the locations, the subcontractors, the exit plan?
7. **Classification of the outsourcing.** Is this a significant outsourcing under FINMA Circular 2018/3? Does it support a critical or important function under DORA? KNOTS' view, for the bank to confirm or reject: no, because no operational function depends on it (sections 1 and 6).
8. **Data protection.** The processor agreement; the cross-border question if any support or control plane access is abroad; the employee monitoring rules that apply to security telemetry; retention periods for the lakehouse copy.
9. **Banking secrecy beyond CID.** The bank must confirm that `confidential` telemetry without CID may leave the bank's premises under its secrecy rules. Otherwise it sets the cap lower (`internal`) or keeps the backend off.
10. **Keys.** Who in the bank holds and rotates the HSM keys? What is the documented procedure for revoking them (the "kill switch") and for what follows?
11. **Termination and transition.** Notice periods, data return and deletion confirmation by the provider, and the transition period.
12. **Incident notification.** Will the provider notify ICT incidents and data breaches that affect the bank, how fast, and to whom?

## 10. The activation, as KNOTS records it

LAYERS L14 and LG11, with BD-001:

1. a deployment setting enables the backend;
2. a passing, signed conformance report for the adapter version and configuration hash is uploaded;
3. an `approver` of the owner group (`ciso-office`) approves, and must not be the requester;
4. a second `platform_admin` activates. Their justification (20 to 2000 characters) names the bank's change and its outsourcing assessment, and they confirm the assessment explicitly (`outsourcingAssessmentConfirmed`).

Each step writes exactly one audit record, carrying the justification. Deactivation needs any one `platform_admin` and takes effect at once.

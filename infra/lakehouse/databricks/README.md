# The lakehouse reference: Azure Databricks for a KNOTS layer backend

The Databricks side of an optional KNOTS layer backend, as Terraform, SQL and job code ([ADR 0019](../../../docs/adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md) section 6.1, LY-033). KNOTS ships it as a **reference**:

- the bank reviews it and applies it through its own change process, with its own pipeline identity;
- KNOTS never creates, alters or runs anything in the workspace. Its only calls are the Files API upload and the registered statements of the adapter (LY-031), as `sp-knots-shipper`.

Nothing here is needed for KNOTS to run. The built-in backend is complete and air-gap capable (NFR-01). The facts for the bank's outsourcing assessment are in [`docs/lakehouse/outsourcing-facts.md`](../../../docs/lakehouse/outsourcing-facts.md). The measurements to make in a real workspace are in [`docs/lakehouse/measurements.md`](../../../docs/lakehouse/measurements.md).

## What it sets, against ADR 0019 section 6.1

| Component | Where | What |
| --- | --- | --- |
| Workspace | `workspace.tf`, `network.tf` | Premium; Switzerland North only (a variable validation); VNet injection; secure cluster connectivity (`no_public_ip`); public network access off (`NoAzureDatabricksRules`); Private Link front end and back end; enhanced security monitoring and automatic cluster update |
| Private Link | `network.tf` | One `databricks_ui_api` endpoint in the workspace VNet serves the REST API (the KNOTS worker's only destination) and the relay ("simplified deployment"). The region's `browser_authentication` endpoint is optional. Every compute route goes through the bank's egress firewall, with no default outbound access |
| IP access lists | `settings.tf` | Enabled, with an allow list of the bank's networks |
| Storage | `storage.tf` | ADLS Gen2 with hierarchical namespace; ZRS or GRS (both in Switzerland); private endpoint only (`public_network_access = "Disabled"`, deny by default, only the access connector by resource instance); no shared keys, no local users, no SFTP, TLS 1.2, infrastructure encryption. One container per catalog |
| Customer-managed keys | `storage.tf`, `workspace.tf` | Keys from the bank's Key Vault Managed HSM for managed services, managed disks (with rotation), the workspace root storage and the catalog storage |
| Unity Catalog | `catalog.tf` | Catalogs `knots_prod` and `knots_test`, each with its own managed storage location, isolated and bound to this workspace only; schemas `bronze`, `silver`, `ops`; the managed volume `bronze.landing`. The owners group owns everything, never a person. Predictive optimisation is off, because `knots-optimize` is explicit and runs on the bank's compute |
| Delta tables | `tables.json`, `tables.tf`, `sql/tables.sql` | `bronze.events` (exactly the export schema of `vibesoar_layers.export`), `silver.signals` (no `ticket_id`), `silver.entities_daily`, `ops.shipments`. Liquid clustering on `(source_id, received_date)`; `delta.deletedFileRetentionDuration` = 7 days (the physical purge horizon); deletion vectors off, so a `DELETE` rewrites the files and `VACUUM` really removes the old ones; change data feed only if `change_data_feed`. **Not** `delta.appendOnly`, because retention needs `DELETE` |
| Principals and grants | `principals.tf`, `grants.json`, `grants.tf` | `sp-knots-shipper`, `sp-knots-ingest` and `sp-knots-retention`, once per environment (`-prod`, `-test`), with exactly the grants of `grants.json`. `databricks_grants` is authoritative, so a grant added by hand is removed at the next apply. People have no grants |
| Authentication | `principals.tf`, `settings.tf`, `providers.tf` | Entra applications of the bank. Their credentials (a client secret in the KNOTS secrets provider, or workload identity federation) never pass through Terraform. Personal access tokens are disabled for the workspace (`enableTokensConfig = false`); workspace admins cannot create tokens for, or run jobs as, principals they do not own (`RESTRICT_TOKENS_AND_JOB_RUN_AS`); legacy access is off |
| Cluster policy | `compute.tf` | Job compute only; the pinned LTS runtime; dedicated or standard access mode; no init scripts from any source, no custom containers, no SSH keys, no pools, no cluster log delivery; local disk encryption; on-demand VMs; tag `owner=knots`; at most `max_workers` |
| SQL warehouse | `compute.tf` | One classic Pro warehouse in the bank's data plane (not serverless), auto stop after 10 minutes. The adapter asks for `INLINE` and `JSON_ARRAY` only, never `EXTERNAL_LINKS` |
| Jobs | `jobs.tf`, `jobs/knots_jobs.py` | Per catalog: `knots-bronze-ingest-<env>` (`COPY INTO` from the volume, every `ingest_interval_minutes`, idempotent by file), `knots-retention-<env>` (daily `DELETE` older than the retention and canary rows after 2 days, then `VACUUM` with the table's own horizon), `knots-optimize-<env>` (weekly `OPTIMIZE`). The code comes from a **pinned commit** (`git_source` with `commit`, never a branch or a tag). Jobs run as the ingest and retention principals on the policy's job clusters, one run at a time, with queueing |
| Audit | `workspace.tf`, `catalog.tf`, `settings.tf` | Diagnostic settings of the workspace (all logs) and of the storage (audit) to the bank's SIEM Event Hub; the system schema `system.access` (`system.access.audit`); verbose audit logs |
| Hunting by people | `sql/hunting_views.sql` | Optional, not applied: views without payloads, rows filtered and titles masked by classification. People get no grant unless the bank decides otherwise |

### The grants

`grants.json` is the only source of grants. Terraform reads it, and `tests/test_lakehouse_grants.py` checks it against `vibesoar_layers.conformance.grants`, the conformance suite's expectations. Names are relative to the catalog.

| Principal | Unity Catalog | Workspace |
| --- | --- | --- |
| `sp-knots-shipper-<env>` (KNOTS' only identity) | `USE_CATALOG`; `USE_SCHEMA` on `bronze` and `silver`; `WRITE_VOLUME` on `bronze.landing`; `SELECT` on `bronze.events`, `silver.signals` and `silver.entities_daily` | `CAN_USE` on the warehouse; SQL access |
| `sp-knots-ingest-<env>` | `USE_CATALOG`; `USE_SCHEMA` on `bronze`, `silver` and `ops`; `READ_VOLUME` on `bronze.landing`; `MODIFY` on the four tables | `CAN_USE` on the cluster policy |
| `sp-knots-retention-<env>` | `USE_CATALOG`; `USE_SCHEMA` on `bronze`, `silver` and `ops`; `MODIFY` and `SELECT` on the four tables (a `DELETE` with a predicate needs both) | `CAN_USE` on the cluster policy |

KNOTS cannot alter or delete what it shipped: the shipper has no `MODIFY`. That is what makes reconciliation meaningful. No principal can create, cluster or pool anything. A TEST principal holds nothing in `knots_prod`, and a PROD principal nothing in `knots_test`. The owners group manages the warehouse and the jobs.

### The landing layout

The shipper (LY-031) writes `/Volumes/<catalog>/bronze/landing/<source>/<day>/<first id>-<last id>-<sha256>.ndjson.gz` for Bronze, and `_silver/signals/<day>/` and `_silver/entities_daily/<day>/` for the Silver history. A source id always starts with a letter, so `_silver` never collides with one. The files are NDJSON with the tables' column names. `knots-bronze-ingest` casts every column to its type, refuses schema changes (`mergeSchema = false`) and fails a load on a malformed record (`FAILFAST`). The run fails visibly, and reconciliation notices the missing rows.

## Operator's steps

In this order, by the bank's platform team, under its change process:

1. **Before the first apply:**
   - the Entra applications of the six principals (application ids into `service_principal_application_ids`);
   - the metastore in Switzerland North;
   - the four HSM keys;
   - the hub private DNS zones;
   - the SIEM Event Hub;
   - the firewall rules for the Azure Databricks service tags of Switzerland North.

   Grant the Azure Databricks first-party application access to the managed services key, which the workspace needs when it is created.
2. **Review the plan** with `terraform plan -var-file=<your file>`. Its creator owns the catalogs only until Terraform hands them to `owners_group`. The pipeline identity must be an account admin for the account-level resources (metastore assignment, service principals) and a metastore admin for the grants.
3. **Apply.** Apply the storage identity first if the HSM team grants per identity: `-target=azurerm_user_assigned_identity.storage_cmk`, then step 4, then the rest.
4. **HSM grants.** The output `hsm_key_users` lists the principal ids that need the role *Managed HSM Crypto Service Encryption User* on their key: the storage account, the managed disks and the workspace root storage.
5. **Git credential.** The run-as principals need a read-only credential for `reference_repository_url`, set by an admin of the bank outside Terraform, for example a GitLab deploy token. It is never in a variable or in the state.
6. **The deploying identity** needs the role *Service Principal User* on `sp-knots-ingest-<env>` and `sp-knots-retention-<env>`, so that the jobs can run as them.
7. **Connect KNOTS** (ADR 0018 instance and LY-031):
   - the connector instance gets the workspace host (output `workspace_host`), the warehouse (output `sql_warehouse_id`) and the volume path (output `landing_volume_paths`);
   - the shipper's OAuth client is its application id (output `shipper_application_ids`) with the bank's Entra token endpoint;
   - its secret goes into the KNOTS secrets provider;
   - the worker's egress allowlist (`VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST`) holds the workspace host, resolved to the private endpoint, and nothing else.
8. **Prove it** with `vs-layers conformance --backend databricks`, then the activation in KNOTS: owner approval by `ciso-office`, a second `platform_admin` with the justification naming the bank's outsourcing assessment, and the explicit confirmation `outsourcingAssessmentConfirmed` (LAYERS L14, BD-001).
9. **Monthly**, run `vs-layers conformance --backend databricks --case purge_effective`.

**Exit:** deactivate the backend in KNOTS, then run `vs-layers decommission --backend databricks`. Then `terraform destroy`, or keep the copy as the bank's own.

## Variables

Every value the bank must decide. None has a default. `example.tfvars` is a fictional example of all of them, with documentation ranges and placeholders.

| Variable | What the bank decides |
| --- | --- |
| `subscription_id` | The Azure subscription (landing zone) of the workspace, its network and its storage |
| `databricks_account_id` | The bank's Azure Databricks account |
| `databricks_auth_type` | How the pipeline authenticates: `azure-cli` (a federated login) or `azure-msi`. Never a personal access token |
| `metastore_id` | The bank's Unity Catalog metastore in Switzerland North |
| `location` | Must be `switzerlandnorth` (LAYERS L13); the validation refuses anything else |
| `resource_group_name` | The resource group to create (the managed one gets `-managed`) |
| `name_prefix` | The prefix of every Azure resource name |
| `tags` | The bank's tags: cost centre, data owner, classification |
| `vnet_address_space` | The VNet's ranges in the bank's IP plan |
| `subnet_prefixes` | The host and container subnets (at least /26 each) and the private endpoint subnet |
| `egress_next_hop_ip` | The bank's egress firewall, the next hop of every compute route |
| `private_dns_zone_ids` | The bank's hub zones `privatelink.azuredatabricks.net` and `privatelink.dfs.core.windows.net` |
| `create_browser_authentication_endpoint` | Whether this workspace hosts the region's single sign-on endpoint |
| `ip_access_allow_list` | The networks that may reach the front end: the admins' network and the KNOTS worker's egress |
| `storage_account_name` | The catalog storage account's name |
| `storage_replication` | `ZRS` or `GRS` (paired with Switzerland West); both keep every copy in Switzerland |
| `cmk_key_ids` | The four HSM keys: managed services, managed disks, workspace root, catalog storage |
| `owners_group` | The bank group that owns the catalogs and manages the warehouse and jobs (ADR 0019: `knots-lakehouse-owners`) |
| `service_principal_application_ids` | The six Entra applications, per environment and role |
| `change_data_feed` | Whether the tables keep a change data feed (only for the bank's own consumers) |
| `runtime_version` | The pinned LTS runtime of the job clusters |
| `node_type_id` | The job clusters' VM size |
| `max_workers` | The most workers per job cluster (1 to 8) |
| `warehouse_size` | The size of the one SQL warehouse |
| `reference_repository_url` | The bank's GitLab mirror of the KNOTS repository |
| `reference_commit` | The reviewed commit of the job code (40 hex digits) |
| `ingest_interval_minutes` | How often the landing volume is loaded (ADR 0019: 5); it bounds the lakehouse's lag |
| `schedule_timezone` | The jobs' time zone |
| `bronze_retention_days` | How long the lakehouse keeps `bronze.events` (KNOTS keeps 14 days locally) |
| `silver_retention_days` | How long it keeps the Silver history |
| `siem_eventhub_authorization_rule_id` | The SIEM's Event Hub namespace rule for the audit logs |
| `siem_eventhub_name` | The SIEM's Event Hub |

### Decisions outside the variables

- **Serverless**: not used, not even for the warehouse. Revisit only after measurement M6 has verified serverless egress control in Switzerland North.
- **Front-end topology**: the reference is the "simplified deployment". A bank with a transit VNet for its users can split the front end into a separate `databricks_ui_api` endpoint there.
- **Hunting by people**: `sql/hunting_views.sql` and its groups (`knots-hunters-confidential`), granted on the views only, if at all.
- **Libraries**: the reference jobs need none, and the policy installs none. If the bank adds one, it goes through its artifact allowlist (metastore-wide) from a UC volume, never from the internet.
- **Spark configuration**: a policy cannot forbid every `spark_conf` key. The reference jobs set none, and job definitions change only through this Terraform.
- **Compliance security profile**: not enabled by the reference. Enhanced security monitoring and automatic cluster update are. A bank whose own standards want the profile adds it to `enhanced_security_compliance`.

## Checking the reference

Offline, in `make check`, the tests in `tests/` check that:

- the grants equal the conformance expectations;
- `bronze.events` equals the export schema, and the three table definitions agree;
- the ADR 0019 settings are present;
- providers are pinned and locked;
- no real identifiers appear (no GUIDs, documentation ranges only, `.example` names only besides the platforms' own endpoints);
- this README names every variable;
- the job code sends what it should.

`terraform fmt -check` and `validate` run in the CI job `lakehouse:terraform-validate` (`ci/validate.sh`). Locally, with the pinned image and nothing installed:

```sh
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e TF_DATA_DIR=/tmp/tf \
  -v "$PWD/infra/lakehouse/databricks:/w" -w /w --entrypoint sh \
  hashicorp/terraform:1.16.5@sha256:c7926feace05d0f7e73542842bf3945924e955a1f782cf000ccbb8d18fa42d77 \
  ci/validate.sh
```

Set `KNOTS_TF_PROVIDER_MIRROR` to a network mirror of `registry.terraform.io` where the public registry is unreachable. If the provider source cannot be reached, the script runs `fmt -check`, says `SKIPPED` and exits 77. CI shows that as a warning, never as a pass.

## Updating the pins

Terraform, `hashicorp/azurerm` and `databricks/databricks` are pinned exactly in `versions.tf` (NFR-10). Pick releases at least two weeks old. Then, with the pinned image:

1. run `terraform init -upgrade`;
2. run `terraform providers lock` for `linux_amd64`, `linux_arm64`, `darwin_amd64`, `darwin_arm64` and `windows_amd64`;
3. commit `.terraform.lock.hcl` together with `versions.tf`, and the image tag and digest of the CI job.

Never edit the lock file by hand.

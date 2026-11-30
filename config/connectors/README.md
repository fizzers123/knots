# `config/connectors/`: connector instances and step providers (FT-061)

The third domain of [ADR 0017](../../docs/adr/0017-configuration-as-versioned-content-rbac-first.md) (CF-053; [ADR 0018](../../docs/adr/0018-connectors-and-actions-as-versioned-content.md) K9 and section 7): **where** each content connector runs and **who** provides each capability's steps, as versioned content with the same life cycle as `rbac` and `sla` (sync, deploy to TEST with a justification, impact, owner approval bound to the hashes, four-eyes promotion, degraded, bounded rollback, break-glass, loading with verification, evidence). The connector **definitions** (how a product is called) stay ADR 0018's own content in `connectors/<id>/`.

| File | What it holds |
| --- | --- |
| `instances.yaml` | per content connector: `endpoint` (a deployment endpoint, `{ deployment: mock-world }`, or `{ url: https://... }`), `tenant`, `secrets` (slot of the definition → secret **reference**), an optional `oauth` client (`tokenPath` below the endpoint or `tokenUrl`, `clientId`, `scope`, `grantEncoding`: `form` or `json`), further non-secret `attributes`, `enabled` |
| `providers.yaml` | per capability: who provides `detect`, `investigate` and `act` (`builtin`, a connector with an enabled instance, or on UEBA's `detect` `builtin+<connector>`); `track` is always KNOTS |
| `tests/*.yaml` | the bank's suite: an instance on its endpoint and tenant, a provider per step |

**Secret references only, never values.** A slot maps to a reference such as `defender-endpoint/api-token`, which the deployment's secrets provider (`VIBESOAR_SECRETS_PROVIDER`: the development file, Vault KV v2 or Azure Key Vault, FT-060) resolves on every call. The schema has no field a credential could go in, and the compiler refuses anything that looks like one with a reason code (CON1, below), whether or not it is one. The stored version, the impact report (a changed reference is shown as `ref:<hash>`) and the evidence bundle therefore never carry a credential.

**Owner.** The owner team of `VIBESOAR_CONFIG_OWNER_GROUP` (demo `ciso-office`), as for the connector definitions (ADR 0018 K5) and every other domain: the pipeline has one owner team, and who approves is code (G17). Platform admins author, deploy and promote (another admin promotes); SOC leads read and may mark a version degraded; auditors read everything.

## Version 1 is today

The shipped baseline (`packages/policy/src/vibesoar_policy/config/baseline/connectors/`, this folder byte for byte) is the instance every product had from the environment before configuration (`vibesoar_worker.connectors.instances.env_instance`): the 19 content connectors on the mock world, tenant `prod`, slot `api-token` → `<id>/api-token`, the OAuth clients of the lakehouse (`sp-knots-hunter`, `/databricks/oidc/v1/token`, `all-apis`) and of Exabeam (FT-021: `knots-ueba-reader`, `/exabeam/auth/v1/token`, `grantEncoding: json`), and the 21 `step_providers` rows the demo seeds. The golden snapshot `packages/policy/tests/golden/connectors-2026-11.json` records it; the worker's tests prove it equals the environment's instance for every content connector on every deployment URL, and the seeded rows.

`mock-world` is a **deployment endpoint**: the address of the demo's simulated products is the installation's `VIBESOAR_MOCK_WORLD_URL` (`http://mock-world:8010` in compose, `127.0.0.1` locally), so version 1 is the same instance on every installation and needs no adoption step. A bank's real product is a literal `https` URL in the document.

## Guardrails in code (`vibesoar_policy.config.connectors.guardrails`)

Each refuses with a reason code, never the value:

- **CON1** references only, never values (CG1, NFR-08): a reference in the grammar every provider names (two to eight lowercase words joined by `/`, otherwise `secret_reference_invalid`); a reference, attribute value or client id that looks like a credential (a PEM block, `Bearer`, a JWT, a token prefix, `key=`, a long or mixed letter-digit word), or an attribute named like one, is `secret_value_in_content`; `tenant` is set by code, never an attribute (`fixed_in_code`);
- **CON2** egress over TLS to a named endpoint (CG2, NFR-09): a literal URL is `https` (`endpoint_not_https`) with a lowercase host, an optional port and a plain path; credentials, a query, a fragment, an escape or `..` are `endpoint_invalid`. The deployment's egress allowlist (`VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST`) and the transport's address checks apply on top, in every process;
- **CON3** `cyberark`, `entra-pim` and `portal` stay code connectors (K3, CG19): no instance (`code_connector_instance`);
- **CON4** every capability names its three steps (`step_provider_missing`), and a connector named as a provider has an enabled instance (`step_provider_without_instance`). A combined provider `builtin+<connector>` (FT-022: KNOTS Simple UEBA's score next to Exabeam's alert risk, `builtin+exabeam`) stands only on UEBA's `detect` step, whose consumers show each source on its own (`step_provider_not_combinable` elsewhere), and its connector has an enabled instance too. Only `builtin` first and one connector: `exabeam+builtin` is not a provider.

## What needs the owner approval

The impact report is the structural diff of the compiled instances and providers. A **new instance**, a **new endpoint** (base URL or deployment endpoint), a new OAuth route or client, a new tenant or attribute, a slot mapped to another reference, an instance switched on, or a **step provider switch** is `wider`: the promotion gate then needs the owner approval. An instance removed or switched off is `narrower` and needs the second admin only. Nobody gains a permission, so the report lists no people, and there is no shadow evaluation (the gate waives it with its reason).

## Loading, and a reference that does not resolve

Every API and worker process loads the PROD version like every domain (verified in the process before it decides, G16) and binds it for every request and job. The worker resolves each connector's instance from it (`vibesoar_worker.connectors.instances`; outside a job, the version the process loaded), builds one egress-checked transport per endpoint, and loads a connector again when the version in force changes its instance. The API's own connector runtime (`vibesoar_api.connector_runtime`) still derives its instances from the environment, which version 1 equals; it follows the domain in a later issue (FT-061's report). The step providers decide once the consumers read the loaded version (FT-061's contract diff 3): until then `step_providers` decides, which version 1 equals. A product the version has no instance of is not called (`instance_not_configured`); an instance switched off refuses every call (`instance_stopped`).

References are resolved on every call, never at load: a reference the provider cannot resolve (missing, denied, the vault down) makes **that connector's** calls fail `secret_unavailable`, its sections show unavailable, and every other connector keeps working (NFR-12). The configuration version itself stays loadable, so a vault outage never stops the jobs of the whole process.

## `demo-v2/`: the `taxii-cti` instance of demo version 2 (AN-032)

ADR 0030 CT1. `demo-v2/instances.yaml` is version 1 with one instance more, `taxii-cti` on the mock world's standard TAXII 2.1 server: tenant `prod`, the reader's secret reference `taxii-cti/api-token`, and as non-secret attributes the instance's name `cti-mock` (Silver's `instanceId`, the graph's `cti.cti-mock`), the discovery URL and API root, the collections by direction (`readCollections`, `advisoryCollections`, `publishCollections`, comma-separated ids) and `defaultClassification: confidential` (an object without a TLP marking, CT4). `demo-v2/providers.yaml` is version 1's. A new instance and a new endpoint are `wider`: the demo reset promotes it with the owner's approval. The sync reads `config/connectors/*.yaml` only, so this folder is never version 1. The publish collection writes as its own low-privilege identity (`knots-sightings-writer`, ADR 0030 CT6), never as the reader: the instance `taxii-cti-publish` (AN-034), a definition of its own, with the reference `taxii-cti-publish/api-token` (CON1: a reference names its own connector). Its attributes name the `taxii-cti` instance it writes for (`instanceId: cti-mock`, whose `publishCollections` is the collection) and the bank's identity that a sighting carries as `created_by_ref` and `where_sighted_refs` (`identityId`, `identityName`, `identityCreated`; Q4 B). A new instance is `wider`: the demo reset's owner approval covers it.

## A bank's own TAXII server (AN-038)

`taxii-cti` reads any TAXII 2.1 API root. The **root-relative** version of its notebooks
(`content-versions/detection-taxii-cti-any-root/`: empty base paths, and the feed reads
`/collections/{{ instance.readCollections | segment }}/objects/`) takes everything that says
*where* from the instance. The notebooks only say *how*:

- `endpoint.url`: the server's API root, `https://<host>:<port>/<api root>`. For OpenCTI
  that is `https://<host>:<port>/taxii2/root`. CON2 checks it: `https`, a host name, a plain
  path;
- `attributes.readCollections`: exactly one collection id. A path may name it only as one
  plain segment (CG4). The broker refuses any other value at render;
- `attributes.instanceId`: the name of Silver's rows, of the graph's `cti.<instance>` and of
  the advisory instance. Indicators of every other instance id stop matching (see
  `vibesoar_worker.cti_indicators`). The scheduled read's cursor belongs to it, so the first
  read after a switch goes 30 days back once (migration 0055);
- `attributes.advisoryCollections` (reports from it become advisories, CT5) and
  `defaultClassification` (CT4).

The impact report marks a new endpoint and every changed attribute `wider`, so the owner
approves where KNOTS reads. Example, an OpenCTI with the read collection
`11111111-2222-4333-8444-555555555555`, a placeholder: the host, the port and the collection
id are the deployment's. OpenCTI shows the id under Data, Data sharing, TAXII collections: it
is the last path segment of the collection's URL (`.../taxii2/root/collections/<id>/`).

```yaml
taxii-cti:
  endpoint: { url: "https://<host>:<port>/taxii2/root" }
  tenant: prod # sent as X-Mock-World-Tenant; a real server ignores it
  secrets: { api-token: taxii-cti/api-token } # the OpenCTI reader's token (Bearer)
  attributes:
    instanceId: cti-opencti
    discoveryUrl: /taxii2/ # informational: TAXII discovery at the server's root
    apiRoot: /taxii2/root/ # informational: the endpoint URL's path
    readCollections: 11111111-2222-4333-8444-555555555555
    advisoryCollections: 11111111-2222-4333-8444-555555555555 # its reports are advisories
    defaultClassification: confidential # an object without a TLP marking (CT4)
```

Without `publishCollections` no sighting is published. The `taxii-cti-publish` instance of
demo version 2 names `cti-mock`; remove it, or switch it off, with this change. The
deployment's egress allowlist (`VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST`) must name the host,
and an internal CA needs the CA bundle (AN-037). A root-relative version at an endpoint
without the API root (the mock world's bare URL) only gets refusals from its own host.

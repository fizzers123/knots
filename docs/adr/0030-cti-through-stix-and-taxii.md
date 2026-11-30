# ADR 0030: Cyber threat intelligence through STIX 2.1 and TAXII 2.1

- Status: Accepted (2026-11-16), except Q1 and Q2. Drafted 2026-11-15 for the ANALYST run (`ANALYST_BACKLOG.md` AN-030 to AN-036); the user decided Q1 to Q7 on 2026-11-16 (table at the end), changed Q4 to B and decided Q8 after the local OpenCTI spike (CT8), and accepted the ADR the same day (AN-001). Q1 and Q2 wait for Legal's answer on the OpenCTI image; only the merge of AN-035 depends on it.
- Builds on: NFR-01, NFR-02, NFR-07, NFR-08, NFR-10, NFR-11, NFR-12, NFR-16; ADR 0014 (the mock world over HTTP); ADR 0018 (connectors and actions as versioned content; kinds in code, CG10); ADR 0019 and 0021 (Bronze, Silver, Gold; capabilities as data products); ADR 0017 (the `connectors` domain of FT-061); ADR 0026 (third-party image licences); the advisories module (`apps/api/src/vibesoar_api/advisories/`, `SEC-ADV`, KN-016).
- Changes: adds a product-neutral connector, `taxii-cti`, with two kinds: a query `cti.objects` and an action `cti.publish_objects`. Adds a TAXII 2.1 server to the mock world. Adds a CTI source for advisories. Adds OpenCTI Community Edition as an optional compose profile, under conditions (CT8), only if Legal answers yes (Q2). The existing `threat-intel` connector and its golden wire log are unchanged.

## Context

The user chose (2026-11-15) STIX 2.1 over TAXII 2.1, with four parts:
- a product-neutral connector kind that consumes and publishes;
- indicators into detections and the entity graph;
- sightings from KNOTS incidents back to the CTI platform;
- advisories gaining a CTI source.

A TAXII 2.1 mock in the mock world serves tests and the default demo. OpenCTI Community Edition is the real product option, under ADR 0026, with its Enterprise Edition switched off. MISP is out (AGPL-3.0, ADR 0026 I3).

### The standards

**STIX 2.1**, OASIS Standard of 10 June 2021 ([HTML](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html); the .docx is the authoritative version). What KNOTS uses:
- **Indicator** (§4.7): `pattern`, `pattern_type` (open vocabulary: `stix`, `pcre`, `sigma`, `snort`, `suricata`, `yara`) and `valid_from` are required. `valid_until` must be later than `valid_from`; without it there is no upper time limit. `indicator_types` and `kill_chain_phases` are optional.
- **Sighting** (§5.2): a relationship object.
  - `sighting_of_ref` is required and must reference an SDO.
  - `where_sighted_refs` may reference only Identity or Location objects. Omitting it "does not imply that the sighting was seen by the object creator".
  - `observed_data_refs` must reference only Observed Data.
  - `count` is 0 to 999,999,999 (0 means "not seen").
  - `first_seen` and `last_seen` are optional.
- **Report** (§4.16), **Vulnerability**, **Relationship** (§5.1), **Identity**, **Marking Definition**.
- **Common properties** (§3.2):
  - `confidence` is an integer 0 to 100; absent means unspecified.
  - `revoked` is permanent: "future versions of the object with this id MUST NOT be created".
  - Versions differ by `modified` (§3.6).
- **TLP.** STIX 2.1 builds in only TLP 1.0, as four fixed marking definitions: WHITE, GREEN, AMBER, RED (§7.2.1.4). TLP 2.0 (CLEAR, GREEN, AMBER, AMBER+STRICT, RED; [FIRST](https://www.first.org/tlp/), authoritative since August 2022) comes as an OASIS-maintained extension, [`extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d`](https://github.com/oasis-open/cti-stix-common-objects/tree/main/extension-definition-specifications/tlp-2.0), with fixed marking-definition ids. That extension is not part of the 2.1 OASIS Standard. FIRST also says TLP "is not a formal classification scheme".

**TAXII 2.1**, OASIS Standard of 10 June 2021 ([HTML](https://docs.oasis-open.org/cti/taxii/v2.1/os/taxii-v2.1-os.html)).
- **Discovery:** `/taxii2/` (§8.2.1). Then the API root, `collections/`, `collections/{id}/objects/` (GET; POST is §5.5), `manifest/`, `objects/{object-id}/versions/` and `status/{status-id}/`.
- **Media type:** `application/taxii+json;version=2.1` (§1.6.8).
- **Paging** (§3.4): `added_after` (the server's time of adding, "not in any way related to dates or times in a STIX object"), `limit`, `next` (opaque to clients) and `match[<field>]`. The envelope sets `more: true` when more remain, and may set `next`. The headers `X-TAXII-Date-Added-First` and `X-TAXII-Date-Added-Last` carry the times.
- **Add Objects** (§5.5): an envelope, answered with **202** and a status resource; duplicates must not cause an error. Status ids should stay queryable for 24 hours (§4.3).
- **Security:** HTTP Basic is the suggested scheme; client certificates are optional (§1.6.9, §8.2.2, §8.3.1). Servers must accept TLS 1.2 and should accept 1.3, and must not use 0-RTT (§8.2.2). Clients must support TLS 1.2 (§8.5.1).

### What KNOTS has today

1. **`threat-intel`** (`connectors/threat-intel/connector.yaml`, mock `vibesoar_connectors_mock.threat_intel`) is a reputation service with the query `intel.indicator` (one value), the events `feeds` and the inventory `indicators`. Its data reach Bronze `bronze-threat-intel`, Silver `silver-threat-intel` and the Silver/Gold dataset `indicators` of the `detection` capability, owner `ciso-office`. The mock's indicators carry `tlp: amber`, `confidence`, `labels` and the C2 `203.0.113.47` and `update-check.example` of `SEC-INC-48213`.
2. **Detections.**
   - KNOTS Simple Detection (`vibesoar_worker.detection`, Sigma-style rules, `sigma.py`) decides events of its log sources.
   - The enrichment's `network` section lists `indicatorTraffic`: sessions towards the ticket's IP indicators.
   - The playbook `ioc-block` and the action `endpoint.block_ioc` push an indicator to Defender, with approval.
3. **Advisories** (`SEC-ADV`, `vibesoar_api.advisories`): applicability checks by CVE, service, tag and product criteria (`matching.py`); children are hunts and vulnerabilities. In the seed, advisories are created by the system actor "from advisory via threat-intel". No worker creates them from a feed yet.
4. **Connectors are content** (ADR 0018). A definition implements kinds in code: it may raise the risk class and lower the blast radius, never the reverse (CG10). Paging strategies are `none`, `next_link` and `skip_top`. TAXII's opaque `next` token with `more` is none of them.
5. **Connector instances are configuration** (FT-061, domain `connectors`): base URL, tenant and the secret reference. A new base URL needs the owner's approval.

## Decision

### CT1 One product-neutral connector, `taxii-cti`, with two kinds

- **The kinds:**
  - **query kind `cti.objects`** (read): reads a collection's objects;
  - **action kind `cti.publish_objects`**: adds objects to a collection.

  They are in `vibesoar_connector_sdk.kinds.cti`, in code, as every kind is (ADR 0018 K2).
- **The connector `taxii-cti`** is a definition (`connectors/taxii-cti/connector.yaml`), not a product: any TAXII 2.1 server serves it (OpenCTI, a sector ISAC, a national CERT feed, the mock).
- **One instance per server**, in the `connectors` domain. An instance holds:
  - the API root URL and the discovery URL;
  - the collections, each with its direction: `read`, `publish` or both;
  - the authentication: `basic` or `bearer`, with the secret reference only (NFR-08);
  - an optional client certificate reference.

  A new instance, a new base URL or a new `publish` collection needs the owner's approval (FT-061). Publishing sends data out, so it is NFR-02's "explicit, configured connector".
- **A new paging strategy, `taxii`** (contract change in `vibesoar_connector_sdk.plan`, a kind change in a release, ADR 0018 section 5):
  - the request carries `added_after` from the cursor, plus `limit` and `next`;
  - the loop continues while `more` is true. Only `more` ends it: a server may cap `limit` silently, so a short page is not the end. A final empty page with `more: false` after a full page with `more: true` is normal (OpenCTI does this);
  - `next` is opaque: sent back unchanged, never parsed or built;
  - `added_after` is exclusive: the server returns objects added strictly after it;
  - the cursor advances to `X-TAXII-Date-Added-Last`.
- **Transport rules:**
  - the `Accept` and `Content-Type` headers sent are the TAXII media type. A received media type is compared by type and `version` only, so parameters such as `charset=utf-8` are accepted;
  - errors are read as the TAXII error object or as plain `application/json` (`title`, `error_code`, `http_status`, as OpenCTI sends); the status code decides;
  - `bearer` is the scheme of OpenCTI service accounts; `basic` stays for other servers;
  - TLS 1.2 or later outside local setups (NFR-09);
  - every page at most 500 objects and the existing `maxPages`;
  - an envelope or object over 1 MiB is refused and counted.
- **Validation at the boundary** (NFR-11). Bronze stores each object as received. Silver validates it with Pydantic models of the STIX subset KNOTS reads (CT2). An object that fails is counted and kept in Bronze with its reason, never passed on.
- **The existing `threat-intel` connector stays** as it is: its reputation query, its feed and its golden wire log. CTI is a second source of the same `indicators` dataset, with its source named.

### CT2 What KNOTS reads, and how

| STIX object | Used as |
|---|---|
| `indicator`, `pattern_type: stix` | an indicator in Silver and Gold, and an entity in the graph (CT3), when its pattern is one of the supported comparisons below |
| `indicator`, other pattern types (`sigma`, `yara`, `snort`, `suricata`, `pcre`) | kept in Silver with `matchable: false`. Sigma rules are not imported into detections in this run |
| `report` | an advisory candidate (CT5) |
| `vulnerability` | CVE ids (`external_references`, `source_name: cve`) for advisory criteria |
| `identity` | the producer (`created_by_ref`), shown as the indicator's source |
| `marking-definition` | TLP and statements (CT4) |
| `relationship` (`indicates`, `related-to`) | the link between an indicator and a report, a malware or a vulnerability, as attributes |
| anything else | counted and kept in Bronze, not read |

**Supported patterns** are a single comparison, or an `OR` of single comparisons, on:
- `ipv4-addr:value`, `ipv6-addr:value`, `domain-name:value`;
- `url:value`, whose host becomes a `domain:` entity with the URL as an attribute, since KNOTS has no URL entity kind;
- `file:hashes.'SHA-256'`, `file:hashes.MD5`, `file:hashes.'SHA-1'`;
- `email-addr:value`, kept as an attribute of the sender domain.

Anything else (`AND`, `FOLLOWEDBY`, qualifiers, other object paths) is `matchable: false` with its reason. The parser is code with its own tests, never `eval`.

**Life of an indicator:**
- A new `modified` replaces the earlier version, and Silver keeps its history. A version whose content differs from the last one only by `modified` is counted `unchanged` and adds no history row.
- `revoked: true` ends it at once.
- **Revoked follows the source** (Q8, decided by the user 2026-11-16). The newest version from the CTI source wins. A later version with `revoked: false` makes the indicator active again. STIX §3.2 calls `revoked` permanent, but OpenCTI serves expired indicators as `revoked: true` and lets an analyst undo a revocation, so KNOTS mirrors the source and does not judge it. Every change of an indicator's state (revoked, un-revoked, expired) writes one audit record and one activity entry.
- Past `valid_until` it stops matching but stays in history.
- `confidence` is kept as given, 0 to 100. Absent stays absent.

**As a platform serves it.** A CTI platform may change what its producer wrote. OpenCTI does (seen in the spike, CT8):
- it rewrites ids to its own standard ids and keeps the original in `extensions[…].stix_ids`. KNOTS keys an indicator by the id the instance serves, the one a sighting must reference (CT6), and keeps the original ids as aliases. Two served objects that share an original id are one indicator (counted `merged_by_alias`);
- `modified` is the platform's update time, not the producer's. Hence the `unchanged` rule above;
- `valid_until` may come from the platform's decay, and `confidence` may be filled when the producer gave none. KNOTS keeps both as served: the instance is the source KNOTS trusts. The runbook says so.

### CT3 Into the entity graph and into detections

**The graph.** Each matchable indicator upserts the `ip:`, `domain:` or `file:` entity of its value. Its attributes gain `cti.<instance>`:
- the STIX id and version (`modified`);
- `indicator_types`, `confidence`, `valid_from` and `valid_until`;
- the TLP;
- the producer's name;
- the collection.

Its `sources` gains the connector id. A known entity only gains the attribute and the source, as FT-091 does for users. When the indicator is revoked or expired, the attribute stays with `active: false`, and turns active again if the source un-revokes it (Q8).

**Detections.**
- **The Gold `indicators` dataset** gets the CTI indicators with their source. Everything that reads it today reads them too: the `threat_intel` enrichment and the `indicatorTraffic` of the network section.
- **A KNOTS Simple Detection rule** "traffic or DNS to an active CTI indicator" turns a FortiGate traffic event or a Defender network event towards an active, matchable CTI indicator into an alert. Its severity comes from the indicator's confidence and type (`high` from confidence 80, else `medium`; data in the rule). *To check:* whether `sigma.py` can look up a dataset. If it cannot, the rule is a decision-flow rule of `detection/decide-detection-rules` (NB-033), and the issue says which it chose.
- **Never an automatic block.** Pushing an indicator to Defender stays the existing `ioc-block` playbook, with its approval and blast-radius limits (NFR-16).
- **The demo's version 1 does not change.** The rule ships disabled in the `detection` domain's current version and is enabled in demo content version 2, so existing detections are unchanged until then.

### CT4 TLP and classification

Incoming TLP decides the KNOTS classification of the objects. The mapping is data in the `detection` domain (`cti.yaml`, owner `soc-leads`):

| TLP (1.0 / 2.0) | KNOTS classification | Default |
|---|---|---|
| WHITE / CLEAR | `internal` | accepted |
| GREEN | `internal` | accepted |
| AMBER, AMBER+STRICT | `confidential`. AMBER+STRICT also never leaves the bank: never republished, never in a sighting's object refs | accepted |
| RED | none | **refused at Silver** and counted (`tlp_red_refused`). TLP:RED is "for the eyes and ears of individual recipients only". A shared SOC tool cannot honour that, so KNOTS does not hold it (Q6, decided by the user) |
| no marking | the instance's default, `confidential` in the demo | accepted |

**Floors in code:**
- RED is never accepted, whatever the mapping says;
- the mapping can only raise a classification;
- an object with two TLP markings takes the stricter.

**The marking vocabulary** recognises markings by id, since a server need not send the marking-definition objects (OpenCTI never serves them over TAXII). Besides the four TLP 1.0 ids and the OASIS TLP 2.0 ids, it holds what OpenCTI serves:
- AMBER+STRICT as OpenCTI's own id, `marking-definition--826578e1-40ad-459f-bc73-ede076f81f37`;
- CLEAR as the TLP 1.0 WHITE id, `marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9`.

OpenCTI already hides TLP:RED from a service account whose group does not allow it. KNOTS's refusal stays the floor all the same: KNOTS never relies on a server's filter.

STIX `statement` markings and OpenCTI's PAP markings are kept as attributes and shown, never interpreted.

### CT5 Advisories from CTI

A `report` from a collection marked `advisories: true` in the instance becomes an advisory `SEC-ADV`.
- **Source:** `cti`, the producer and collection shown.
- **Title and description** from the report's `name` and `description`, as plain text in markdown, sanitized like every description (NFR-11).
- **Criteria** from the referenced vulnerabilities (`CVE-…`) and the referenced `software` objects (`product:<name> = <version>` from their `name` and `version`; a version range in free text is not parsed, and the analyst adds that criterion).
- **No duplicates.** It is created once per STIX id. A later `modified` adds a system note with what changed and never reopens a closed advisory.
- **Revoked:** a system note, and nothing else.
- **Who works it:** the first detection team (`soc-l2`), as seeded advisories are.
- **The existing flow follows:** applicability check, hunts and vulnerabilities as children (KN-016).

Each creation is one `ticket.created` (one audit record, one activity entry), with `via: taxii-cti`.

### CT6 Sightings back to the CTI platform

On an incident whose entities match an active CTI indicator, an analyst may **report a sighting**. These rules apply:
- **A person starts it, never a rule** (in this run). The preview shows the exact STIX JSON that will leave.
- **The sighting:**
  - `sighting_of_ref` is the indicator's id, as received from that same instance; KNOTS never publishes a sighting of another platform's indicator;
  - `count`, `first_seen` and `last_seen` come from the incident's evidence;
  - `created_by_ref` is the bank's identity object (configured per instance);
  - `where_sighted_refs` is always the bank's identity, the same as `created_by_ref` (Q4 B, changed by the user 2026-11-16 after the OpenCTI spike: OpenCTI drops sightings without `where_sighted_refs`). The instance has no setting for it. The envelope carries the bank's identity object and the sighting;
  - `object_marking_refs` is the instance's outgoing TLP, AMBER by default, never CLEAR without the owner's approval. KNOTS writes the TLP 2.0 marking through the OASIS extension and, where one exists, the TLP 1.0 equivalent (WHITE for CLEAR, GREEN and AMBER as they are; AMBER+STRICT has none) (Q5, decided by the user). The TLP 1.0 equivalent is the one that survives: OpenCTI drops TLP 2.0 marking refs on inbound, and refuses the TLP 2.0 marking-definition object (403) from a writer without the right to set markings. So KNOTS sends the refs only, never the marking-definition object.
- **No observed data, no internal names.** The sighting carries no `observed_data_refs`, no host names, IPs of the bank, user ids, mail addresses or CID. A code check refuses a payload that contains a value of an internal entity (`sighting_leaks_internal_value`).
- **Idempotent.** The id is a UUIDv5 of the incident, the indicator id and the instance, so a retry never creates a second sighting. `cti.publish_objects` carries it as its idempotency key (NFR-12).
- **Risk and approval:** the risk class is `medium`, so one approval by a senior role, who is not the requester (the existing `actionRuns.medium` step; Q7, decided by the user). The run is an action run with dry run (`preview`, the JSON) and confirmation.
- **The answer:** 200 or 202 with a status resource are both accepted (OpenCTI answers 200). The status is polled until it says success or failure, within the 24 hours the server keeps it. **The status alone never proves the sighting arrived:** OpenCTI reported "complete" for a sighting it had dropped. The publisher confirms by reading the object back by its KNOTS id, found in `x_opencti_stix_ids` where the server rewrote the id (over TAXII, `extensions[…].stix_ids`), and checks its TLP marking. Only a read-back makes the result "published"; otherwise it is "not confirmed". The result is a system note on the incident. A retry stays safe: OpenCTI kept one object on a second POST, though it bumped `modified`.
- **A dedicated writer identity per push collection.** Each publish collection writes as its own low-privilege identity (for example `knots-sightings-writer`), separate from the reading account, and KNOTS publishes with that identity's token only. Observed in the spike: a TAXII user who was not an authorized member of a push collection could still post to it, and the data was written as the collection's identity (an administrator in the probe). With a low-privilege identity, a post that should not get in gains no more than that identity's rights. Reported to the user.

### CT7 The TAXII 2.1 mock

`vibesoar_connectors_mock.taxii`, served by the mock world (ADR 0014). It serves:
- discovery, one API root, collections, objects (GET with `added_after`, `limit`, `next`, `more`, `match[type]`, `match[id]`; POST of an envelope with 202 and a status), manifest, versions and status;
- the TAXII media type, Basic and Bearer authentication, and the mock world's failure injection as TAXII errors;
- **an OpenCTI-like tenant** that mimics what the spike saw, so the client is proven against both the standard and a real server's habits: an empty last page with `more: false` after a full page with `more: true`; an opaque base64 `next`; a silently capped `limit`; `Content-Type` with `charset`; `application/json` errors; ids rewritten with the original in `extensions[…].stix_ids`; `modified` set to the server's time; `valid_until` and `confidence` filled; expired indicators served `revoked: true`; 200 on POST; a sighting without `where_sighted_refs` dropped while the status says complete.

Its demo content is fictional and coherent with the stories:
- indicators for `203.0.113.47`, `update-check.example`, the stealer's SHA-256 and `invoices-portal.example`;
- a report about 7-Zip CVE-2025-0411 (`SEC-INC-48213`'s initial access);
- one revoked indicator, one expired, one TLP:RED (refused), one with an unsupported pattern, and one Sigma indicator;
- a writable collection `knots-sightings`.

**Discovery path.** TAXII puts discovery at `/taxii2/` at the server's root. The mock world serves products under base paths, so the mock answers at `/taxii/taxii2/`, and the instance names its discovery URL explicitly. The same setting fits a real server behind a reverse proxy.

**The default demo uses the mock** (`taxii-cti` instance `cti-mock`). The golden wire log gets a new file for it. The existing file stays frozen.

### CT8 OpenCTI Community Edition: an optional profile, under conditions

**The verdict:** a stack of OpenCTI CE with only allowed main programs is possible. It needs four substitutes or omissions; the two unproven ones (Valkey, versitygw) worked in the spike of 2026-11-16 (below), in a short run. It also needs **one decision by the user and Legal**: the platform image contains the Enterprise Edition code, inactive, under a commercial licence (ADR 0026 I3). It has **no SSO** in CE (NFR-03). So OpenCTI is an **optional profile**, off by default. The mock is the demo. OpenCTI is documented as a tested integration once AN-035 has proven it (Q1).

**The user's decision (Q1 and Q2, 2026-11-16): ask Legal first.** The merge of AN-035 waits for Legal's answer on the EE code in the image. Only on a yes does the profile `KNOTS_OPENCTI=full` get merged. Everything else in this ADR (CT1 to CT7, CT9) does not depend on that answer: the connector, the kinds, the mock, the graph and detection, advisories and sightings are built and proven against the mock.

**The spike of 2026-11-16.** The user directed a local development-and-testing trial on a developer PC. The EE licence's section 2 permits copying the EE Software solely for development and testing. Nothing was merged. The results are internal: the EE licence forbids disclosing test results of the EE Software to third parties. What ran, pinned by version and digest:

| Image | Licence of the main program |
|---|---|
| `opencti/platform:7.261116.0@sha256:c80c4c863a431f67264e1f4eb57a2bac3a0fef0ff5073ecd1c709bc82620bc47` | CE Apache-2.0; EE files in the same image under "OpenCTI EE License v1.0", marked by per-file headers |
| `opencti/worker:7.261116.0@sha256:b66ea1fad64d2f092477a4f7bf35826fc1d2faaae8cca1b15bc3e5164e1c2e3b` | Apache-2.0 |
| `opensearchproject/opensearch:3.8.0@sha256:fafe3fc3587088674669235575aa166228c48bdb940294a8cdbbc1da75236a40` | Apache-2.0 |
| `valkey/valkey:9.1.3-alpine@sha256:bf09d58e96d6b4524a15396b65b242bbe18beebbcc15a04d8ee75ddac62fae0b` | BSD-3-Clause |
| `rabbitmq:4.3.7-management@sha256:8e913a7748f808be4ce117c3df11817935775bcd83934d4de92441a7e93e9899` | MPL-2.0 |
| `versity/versitygw:v1.11.0@sha256:8319a530d08d537426e2f855bae5280709795dc73a3f0c347973ef915d6343c5` | Apache-2.0 |

Results:
- **Size:** healthy in about 50 s; about 3.4 GiB of memory in total (OpenSearch 2.7 GiB with `-Xmx2g`, the platform 0.4 GiB idle). OpenCTI's docs ask for 2 cores and 8 GB for the platform and 2 cores and 8 GB or more for the search engine.
- **Valkey** works (locks, streams, pub/sub). **versitygw** works (path-style, bucket auto-created, multipart, checksums). Q3 is settled on versitygw; SeaweedFS is not needed.
- **EE inactive:** `settings.platform_enterprise_edition` reads `license_enterprise: false`, `license_validated: false`, `license_by_configuration: false`, readable by the TAXII service account.
- **Isolation:** the egress tests on the `internal: true` network passed from platform, worker and OpenSearch (no DNS, no route, `hub.filigran.io` timed out). Telemetry, Hub, XTM One and usage metrics logged "not started (disabled by configuration)".
- **TAXII:** read with a service account holding TAXIIAPI, APIACCESS and APIACCESS_USETOKEN, over Bearer. The quirks are in CT1, CT2, CT4 and CT6, and the mock mimics them (CT7).
- **Unproven:** long runs; OpenCTI's UI in a browser (its CSP allows images from any `https://` source); `xtm_one_url` defaults to `https://common.xtm1.filigran.io`, inert without a token; the profile may not name that variable (below), so the network stays the control.
- **LTS builds** block the API until a licence is validated. A bank that wants OpenCTI's LTS line needs a Filigran agreement.

**The images** (official `docker-compose.yml` of [OpenCTI-Platform/docker](https://github.com/OpenCTI-Platform/docker/blob/master/docker-compose.yml), checked 2026-11-15; licences from each project's own repository):

| Component | Official image | Main program's licence | Under ADR 0026 | In KNOTS |
|---|---|---|---|---|
| Platform | `opencti/platform` (7.261109.0, the latest GitHub release on 2026-11-09; the spike ran 7.261116.0) | CE: Apache-2.0. EE files: "OpenCTI Enterprise Edition License", in the same image ([LICENSE](https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE)) | I2 for CE; the EE part is commercial terms, so **I3: a decision of the user and Legal** | only after that decision; EE off (below) |
| Worker | `opencti/worker` | Apache-2.0 (same repository) | allowed (I2) | yes |
| Client library `pycti` | inside worker and connectors | Apache-2.0 ([client-python](https://github.com/OpenCTI-Platform/opencti/tree/master/client-python)) | allowed | yes |
| Search | `docker.elastic.co/elasticsearch/elasticsearch` | the binaries are under the Elastic License 2.0; the AGPL-3.0 option covers source only ([Elastic licensing FAQ](https://www.elastic.co/pricing/faq/licensing)) | **blocked (I3)** | substitute **OpenSearch** |
| Search, substitute | `opensearchproject/opensearch` (3.8.0 in OpenCTI's own `docker-compose.opensearch.yml`) | Apache-2.0 ([LICENSE](https://github.com/opensearch-project/OpenSearch/blob/main/LICENSE.txt)) | allowed (I2) | yes. OpenCTI supports it officially ([dependencies](https://docs.opencti.io/latest/deployment/overview/#dependencies); `ELASTICSEARCH__ENGINE_CLIENT=opensearch`) |
| Cache and streams | `redis` (8.x) | 7.4 to 7.8: RSALv2 or SSPLv1; from 8.0: RSALv2, SSPLv1 or AGPLv3 ([LICENSE](https://github.com/redis/redis/blob/unstable/LICENSE.txt), [redis.io](https://redis.io/legal/licenses/)) | **blocked (I3)** | substitute **Valkey** |
| Cache, substitute | Valkey (9.1.3, 2026-10-26; image `valkey/valkey`) | BSD-3-Clause ([COPYING](https://github.com/valkey-io/valkey/blob/unstable/COPYING)) | allowed (I2) | **worked in the spike**; long runs unproven. OpenCTI's docs never mention Valkey (they require Redis ≥ 7.1). A pull request replacing Redis with Valkey in the official compose was closed unmerged in 2024 ([#242](https://github.com/OpenCTI-Platform/docker/pull/242)). AN-035 proves it or stops |
| Queue | `rabbitmq:4.3-management` (Docker Official Image) | MPL-2.0 ([LICENSE](https://github.com/rabbitmq/rabbitmq-server/blob/main/LICENSE)) | allowed (I2) | yes. Note: under Broadcom, free patches only within each series' community support window ([release information](https://www.rabbitmq.com/release-information)) |
| Object storage | `pgsty/silo` (the community MinIO fork the official compose uses since `minio/minio` stopped publishing) | AGPL-3.0 ([pgsty/silo](https://github.com/pgsty/silo)) | **blocked (I3)** | substitute |
| Object storage, upstream | `minio/minio` | AGPL-3.0; repository archived 2026-04-24, "community edition is now distributed as source code only" ([minio/minio](https://github.com/minio/minio)) | **blocked (I3)** | no |
| Object storage, substitute | **versitygw** first ([Apache-2.0](https://github.com/versity/versitygw)), **SeaweedFS** as the fallback ([Apache-2.0](https://github.com/seaweedfs/seaweedfs)) (Q3, decided by the user). Also considered: RustFS ([Apache-2.0](https://github.com/rustfs/rustfs)), Zenko CloudServer ([Apache-2.0](https://github.com/scality/cloudserver)); image `versity/versitygw` | Apache-2.0 | allowed (I2) | **versitygw worked in the spike**, so SeaweedFS is not needed. OpenCTI says it "is compatible with any tool following the S3 standard" ([clustering](https://docs.opencti.io/latest/deployment/advanced/clustering/)) and uses path-style requests; none of these is tested by OpenCTI. AN-035 proves versitygw, and SeaweedFS only if versitygw fails. Garage is AGPL-3.0 (blocked); Ceph RGW is LGPL and too heavy for a demo |
| Connectors | `opencti/connector-*` (export-file-stix, import-file-stix and others) | Apache-2.0 ([connectors LICENSE](https://github.com/OpenCTI-Platform/connectors/blob/master/LICENSE)) | allowed (I2) | **none needed.** TAXII 2.1 collections, TAXII Push and TAXII feed ingestion are in CE without a connector ([feeds](https://docs.opencti.io/latest/usage/feeds/), [TAXII push](https://docs.opencti.io/latest/usage/import/taxii-push/), [TAXII feeds](https://docs.opencti.io/latest/usage/import/taxii-feed/)); no EE check was found in their code |
| XTM One, XTM Composer | `xtmone/*`, `filigran/xtm-composer` | XTM One: not verifiable (repository not public). XTM Composer: the same CE/EE dual licence | **omitted** | no. XTM One is a second way to activate EE, and Composer mounts the Docker socket |

**Enterprise Edition stays off.** EE is activated three ways ([docs](https://docs.opencti.io/latest/administration/enterprise/); `src/modules/settings/licensing.ts`), and each needs a PEM licence signed by Filigran's CA, which is embedded in the image:
- the variable `APP__ENTERPRISE_EDITION_LICENSE`;
- an administrator pasting a licence in Settings;
- XTM One (`XTM__XTM_ONE_URL` with `XTM__XTM_ONE_TOKEN`).

On premises, EE "is reserved to organizations that have signed a Filigran Enterprise agreement". KNOTS ensures:
1. The compose profile never sets `APP__ENTERPRISE_EDITION_LICENSE`, `XTM__XTM_ONE_URL` or `XTM__XTM_ONE_TOKEN`. `scripts/check_licenses.py` fails on a compose file that names them (a new check next to ADR 0026 I4).
2. XTM One and XTM Composer are not in the stack.
3. The only OpenCTI administrator is a local account whose password is in the secrets provider, held by the platform admins. No setting stops an admin from pasting a licence, so this is a control, not a guarantee.
4. A readiness check in the worker reads OpenCTI's settings through its API every 15 minutes. It reads `settings.platform_enterprise_edition.license_validated` and flags `license_enterprise` (field names from the spike). If EE shows as active, `/readyz` turns degraded with `opencti_enterprise_active`, the CTI connector stops publishing, and one audit record is written. Its test runs against a stubbed settings answer: a real fake-licence test would need the forbidden variable.
5. **For Legal (Q2, the user decided to ask):** the EE code is in the image, inactive. The EE licence allows its use without an agreement only as its section 2 says. Whether pulling and running the unmodified image is within that is the question for Legal. Two further questions go with it:
   - the clause forbidding disclosure of EE test results to third parties: what it covers when the bank shares its findings with auditors, a supervisor or other banks;
   - whether the bank may report a security finding to Filigran, such as the push-collection authorization finding of CT6.

   ADR 0026 I3 says this is a decision of the user and Legal, never only a list entry. The user directed the local development-and-testing trial of 2026-11-16 (above). Until Legal answers yes, no OpenCTI image is listed in `[images]` or named in a tracked compose file, and the profile is not merged.

**Air gap and telemetry (NFR-01).** OpenCTI sends usage telemetry to `telemetry.filigran.io` every 6 hours, **on by default**, with no documented opt-out ([usage telemetry](https://docs.opencti.io/latest/reference/usage-telemetry/)). It also probes `hub.filigran.io` hourly. The profile therefore:
- sets `TELEMETRY_MANAGER__ENABLED=false` (in the code, `telemetryManager.ts`, but undocumented, so it may change);
- sets `HUB_REGISTRATION_MANAGER__ENABLED=false` and `XTM__XTMHUB_URL=""`;
- **and, as the real control,** runs every OpenCTI service on an `internal: true` compose network with no route out. Only the KNOTS worker reaches OpenCTI's TAXII endpoint, and no browser reaches it unless the operator opens the local UI port. The flags reduce what is attempted; the network is what stops it.

**No SSO in CE (NFR-03).** Since 7.260224.0, OIDC, SAML, LDAP and the other SSO methods are EE features ([breaking change](https://docs.opencti.io/latest/deployment/breaking-changes/7.260224.0-SSO-authentication-migration/)). In the demo, OpenCTI's UI is for the operator only, bound to `127.0.0.1`, with a local account, and KNOTS uses a service account token over TAXII. A bank that wants analysts in OpenCTI's UI with Keycloak needs EE, and so a Filigran agreement: the I3 decision again.

**ADR 0026 rules for each allowed image:**
- pinned by version and digest;
- listed in `[images]` with its main program, licence, date and reason;
- an SBOM;
- unmodified, configured by environment and mounted files only;
- pulled from the vendor's registry or the bank's mirror (I5).

Sizes and hardware are in the spike's results above. AN-035 confirms them for the images it pins before the compose change, as FT-060 did for OpenBao.

**If a clean stack is not possible.** If Legal says no to Q2, or Valkey or versitygw fail in AN-035's longer runs, AN-035 stops and reports. Then the mock is the demo, and `docs/` describe OpenCTI as an integration that a bank runs under its own licence terms: a TAXII 2.1 server that `taxii-cti` reads and publishes to.

### CT9 Events, audit, degradation

- **Ingestion** writes counts per instance, collection and run (`cti.ingested`: objects read, accepted, refused per reason). One audit record per run, never per object, except a change of an indicator's state (CT2, Q8), which writes its own audit record and activity entry.
- **An advisory creation, a sighting request, an approval and a publish** each write one audit record and one activity entry.
- **An outage of the CTI server degrades only CTI** (NFR-12). Indicators already in Gold stay. The connector page shows the instance as unavailable, the cursor keeps its place, and no ticket view breaks.

## Consequences

- Any TAXII 2.1 server can feed KNOTS and receive its sightings: OpenCTI, an ISAC or a national CERT. No product is wired into the code.
- The SOC sees where an indicator came from, how confident its producer is, and its TLP, on the entity and in the incident.
- Sharing out is narrow by design: sightings only, a person starts each one, one approval, no internal values, AMBER by default.
- OpenCTI costs a licence decision, a longer run of the two substitutes the spike proved briefly, and an operations note (no SSO, telemetry, LTS needs an agreement). The mock carries the demo without any of it.
- KNOTS cannot trust a TAXII server's status or its filters alone: a sighting is confirmed by read-back, and the RED refusal stays in KNOTS.
- A new paging strategy and two kinds are a release change to the connector SDK, with a new golden file.

## Alternatives

- **A connector per product** (OpenCTI's GraphQL API, MISP's REST API). Rejected: it ties KNOTS to one product's API. STIX and TAXII are the OASIS standards, and both products speak them. OpenCTI's own `stixBundlePush` over GraphQL (needs CONNECTORAPI) was not tested in the spike.
- **MISP as the real product.** Out: core AGPL-3.0, ADR 0026 I3, unless the user and Legal decide otherwise.
- **OpenCTI in the default stack.** Rejected for now: the EE licence question, no SSO, telemetry on by default, two substitutes proven only in a short spike, and the weight of OpenSearch, RabbitMQ, a cache, an object store and the platform on a demo PC.
- **Import Sigma indicators as detection rules.** Not in this run: a rule from outside needs the detection domain's life cycle (review, shadow, promotion), not an automatic import.
- **Automatic sightings** for every match. Not in this run: every outgoing object is a disclosure, so a person decides each one first.

## Decisions for the user

| # | Decision | Options | Recommendation | Decision of the user |
|---|---|---|---|---|
| Q1 | OpenCTI in the stack | **A** an optional compose profile (`KNOTS_OPENCTI=full`), off by default; the mock is the default demo. **B** in the default stack. **C** not in the stack; documented as an integration only. | **A**, if Q2 is yes and AN-035 proves Valkey and an S3 substitute. Otherwise **C**. B makes every demo reset depend on five more services and a licence question. | Decided by the user 2026-11-16: **A**, together with Q2: ask Legal first. Only on a yes, the optional profile `KNOTS_OPENCTI=full`, off by default; the STIX/TAXII mock is the default demo. AN-035 waits for Legal's answer; AN-030 to AN-034 and AN-036 do not. |
| Q2 | The EE code inside the OpenCTI image (ADR 0026 I3) | **A** ask Legal whether running the unmodified image with EE inactive is within the EE licence's section 2 without an agreement; build AN-035 only on a yes. **B** accept it now as "aggregation of an unmodified image, EE never activated". **C** no OpenCTI. | **A.** It is exactly the case I3 reserves for the user and Legal. The CE part is Apache-2.0; the question is only the EE files. | Decided by the user 2026-11-16: **A**, ask Legal whether the unmodified image with EE inactive is allowed without an agreement (recommended). AN-035 waits for the answer. The same day the user directed a local development-and-testing trial (CT8); Legal is also asked about the test-results disclosure clause and about reporting a security finding to Filigran. The merge still waits. |
| Q3 | Which S3-compatible store replaces MinIO | **A** SeaweedFS (Apache-2.0, mature). **B** RustFS (Apache-2.0, 1.0 line since late 2026). **C** versitygw (Apache-2.0, a gateway to a local file system). | **C** first, A as fallback, both to be proven by AN-035. versitygw is the smallest moving part for a demo (a gateway on a volume). SeaweedFS is the more established store if versitygw's S3 coverage falls short. *To check:* both against OpenCTI's path-style requests and bucket auto-creation. | Decided by the user 2026-11-16: **C then A**, versitygw first, SeaweedFS as fallback, both to be proven by AN-035 (recommended). versitygw worked in the spike of 2026-11-16; SeaweedFS is not needed. |
| Q4 | What a sighting says about the bank | **A** `created_by_ref` is the bank's identity, `where_sighted_refs` omitted, TLP:AMBER, no observed data. **B** also `where_sighted_refs` as the bank's identity. **C** anonymous: no `created_by_ref`, the sector platform's own pseudonym. | **A.** It says what was seen and when, with the least about the bank's estate. B adds nothing the recipient does not already know from the authenticated account. C depends on the platform. | Decided by the user 2026-11-16: **A** (recommended). **Changed by the user 2026-11-16 after the OpenCTI spike to B**: `where_sighted_refs` = the bank's identity, still no observed data, TLP:AMBER. OpenCTI drops sightings without `where_sighted_refs`. |
| Q5 | TLP 1.0 or TLP 2.0 markings on what KNOTS publishes | **A** TLP 2.0 through the OASIS extension, plus the TLP 1.0 equivalent where one exists. **B** TLP 1.0 only (the standard's built-in markings). **C** TLP 2.0 only. | **A.** FIRST's TLP 2.0 is the current scheme, and some consumers only read the 2.1 standard's built-in TLP 1.0 markings. KNOTS reads both. | Decided by the user 2026-11-16: **A**, TLP 2.0 through the OASIS extension plus the TLP 1.0 equivalent (recommended). |
| Q6 | TLP:RED objects | **A** refused at Silver, counted. **B** accepted as `confidential` with a named reader list. | **A.** A shared SOC tool cannot keep RED to the named recipients. | Decided by the user 2026-11-16: **A**, TLP:RED refused at Silver and counted (recommended). |
| Q7 | Who approves a sighting | **A** one senior approver, not the requester (the existing `medium` floor). **B** two approvers (`high`). **C** none, with the requester's confirmation. | **A.** A sighting discloses little (CT6), and the code refuses internal values. One second person is the four-eyes a bank expects for an outgoing disclosure. | Decided by the user 2026-11-16: **A**, one senior approver, not the requester, per sighting (recommended). |
| Q8 | A revoked indicator the source later un-revokes | **A** the source wins: the newest version decides, so the indicator becomes active again. **B** STIX's rule: revoked is final in KNOTS. | Raised by the spike: OpenCTI serves expired indicators as revoked and allows un-revoking. | Decided by the user 2026-11-16: **A**, revoked follows the source; the newest version from the CTI source wins, and every change is recorded in activity and audit. |

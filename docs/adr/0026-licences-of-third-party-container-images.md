# ADR 0026: Licences of third-party container images

- Status: Accepted (2026-11-14, the user's decision: option 1). Raised by FT-060 step 2, when the OpenBao image failed a check the allowlist was never written for.
- Builds on: NFR-01 (offline, air-gap), NFR-10 (supply chain: lockfiles, exact versions, CycloneDX SBOM, licence allowlist, dependency audit), ADR 0001 (stack), ADR 0022 E6 (the precedent for a written exception).
- Changes: the scope of `licenses-allowlist.toml` is stated. Third-party images get a rule of their own and a list of their own.

## Context

`licenses-allowlist.toml` and `scripts/check_licenses.py` check the Python and npm packages that become part of KNOTS: the packages in `uv.lock`, in `pnpm-lock.yaml` and in the web bundle. The editor image has its own inputs and SBOM (ADR 0022). Nothing says what applies to a third-party server image that the stack runs as a service of its own, unmodified. Four such images exist today:
- `postgres:16.14-alpine`;
- `quay.io/keycloak/keycloak:26.8.0`;
- Caddy, in the homelab kit;
- OpenBao, which FT-060 step 2 adds.

FT-060 step 2 checked OpenBao 2.7.2 (`quay.io/openbao/openbao:2.7.2`, digest `sha256:5046911075e137e154ce49ab051502f4ec7cf367d484ae4a4dce665d9b90561f`). It used the vendor's release SBOM and the image's attestation, without pulling anything.
- OpenBao itself is MPL-2.0, which is on the allowlist. It is the community fork of Vault from before Vault's move to the BUSL.
- **The base image** is Alpine Linux, which ships GPL-2.0 packages: BusyBox and a few others.
- **Libraries compiled into the binary** include licences outside the allowlist: CC0-1.0 (`zeebo/blake3`), Unicode-DFS-2016 (`go-textseg`) and CC-BY-SA-4.0 (the documentation of `opencontainers/go-digest`). `hashicorp/vic` vendors a whole operating-system tree, so file-level detection reports about 60 licences for it.
- **About 20 modules show up as `LicenseRef-<hash>` or `NOASSERTION`.** The scanner did not recognise their licence text. Examples are `prometheus/client_golang` (Apache-2.0) and `jackc/pgx` (MIT).

Postgres Alpine has the same Alpine GPL packages and was never flagged, because no check looks at images.

A bank's legal review distinguishes two cases:
- **Linking or modifying** third-party code inside our own product. The allowlist exists for this case.
- **Aggregating** separate, unmodified programs next to it. They talk to us only over a network protocol or an API.

Copyleft licences (GPL, LGPL) put no obligations on a program that only talks to a GPL program over the network. They do apply to whoever **distributes** the GPL program, and that duty is to provide or offer its corresponding source.

## Decision

### I1 The allowlist covers what we build
`licenses-allowlist.toml` and its exceptions apply to every dependency that becomes part of a KNOTS artefact:
- the Python packages;
- the npm packages and the web bundle;
- the editor image's inputs (ADR 0022);
- every layer we add to an image we build ourselves (`vibesoar-backend`, `vibesoar-web`).

This is unchanged.

### I2 A third-party image used unmodified is checked as one program
A third-party image is allowed when all four of these hold:
- the stack runs it as a service of its own;
- it runs unmodified: no layer added, no file replaced, only configuration and mounted files;
- it is reached only over a network protocol or an API;
- its **main program** carries a licence on the allowlist, or an exception with a reason.

Its bundled operating-system packages and libraries may carry any open-source licence, including copyleft (GPL, LGPL, any version) and public-domain dedications (CC0, Unlicense). `LicenseRef-*` and `NOASSERTION` entries are recorded, not blocking.

The main programs today:

| Image | Main program | Licence |
|---|---|---|
| `postgres` | PostgreSQL | PostgreSQL License (permissive, BSD-like) |
| `keycloak` | Keycloak | Apache-2.0 |
| `openbao` | OpenBao | MPL-2.0 |
| `caddy` (homelab kit only) | Caddy | Apache-2.0 |

The PostgreSQL License is permissive and OSI approved, but it is not on the allowlist, so the `postgres` entry carries an exception with that reason. It is not added to `allowed`, because the allowlist governs what we build (I1).

### I3 Never in a third-party image's main program
The following need a new decision by the user and Legal, never only a list entry:
- network-copyleft or source-available licences: AGPL, SSPL, BUSL, the Elastic License, Commons Clause;
- non-commercial or field-of-use limits;
- commercial terms.

### I4 Pinned, listed and with an SBOM
- **Pinned:** every third-party image in `infra/` and `e2e/stack/` is pinned by version **and** digest (`name:version@sha256:...`), and any upgrade is a reviewed change.
- **Listed:** each image is listed in a new `[images]` table in `licenses-allowlist.toml` with:
  - the image and digest;
  - the main program and its licence;
  - the date reviewed;
  - one line of reason, for Legal.
- **Checked:** `scripts/check_licenses.py` fails when a compose file names a third-party image that is not in the table, or names one with another digest.
- **SBOM:** CI stores a CycloneDX SBOM per listed image, the vendor's attestation or a scan of the pinned digest, next to the Python, npm and editor SBOMs.
- **Review at each upgrade:** the reviewer reads the SBOM's licences that are outside the allowlist, and records anything new under I3 before the digest changes.

### I5 Distribution
- **The demo and a bank's own deployment:** the stack pulls the images from their vendor's registry, or from the bank's mirror of it, so KNOTS distributes nothing.
- **An offline bundle for an air-gapped site (NFR-01) that carries the images:** that is distribution. The bundle then also carries, or offers in writing, the corresponding source of the copyleft packages: the Alpine `aports` and package sources at the pinned version, and the upstream source of the main program. The runbook's air-gap section says so.

### I6 Applies to the images that exist
- **Postgres and Keycloak** come under I2 and I4. Today both are pinned by version only, so both get their digest.
- **FT-060 step 2:** adds OpenBao under these rules and pins all three digests (`infra/docker-compose.yml` and `e2e/stack/`). It also adds the `[images]` table, the check in `check_licenses.py` and the images' SBOM target.
- **FT-090:** records the result in the threat model and in `docs/history/features/FEATURES_SUMMARY.md`.

## Consequences
- OpenBao can run in the demo stack without an exception per library. The rule is the same for every third-party service, and Legal reviews it once.
- The SBOMs show what every image bundles, so a bank's vulnerability and licence scanners see the same picture we do.
- Each image upgrade costs a short review: the digest, the SBOM and the new licences.
- A future third-party service with a network-copyleft or source-available licence is stopped by I3. Vault 1.14 or later (BUSL), Elasticsearch (SSPL or the Elastic License) and MongoDB (SSPL) would be.

## Alternatives
- **Build our own OpenBao image** from source on a base with only allowlisted licences, for example distroless or scratch, with the Go modules re-checked. This was rejected for now:
  - every OpenBao release becomes ours to build, sign and patch;
  - the compiled-in Go modules would still carry CC0, Unicode and CC-BY-SA texts;
  - Postgres and Keycloak would need the same.
- **Keep the Vault-API mock** for the demo and leave OpenBao out. This was rejected: the real Vault client code would never be shown against a real KV v2 and AppRole, and the question would come back with the first bank.
- **Add every off-list licence to the allowlist.** This was rejected: it would also let GPL code into our own packages, which I1 keeps out.

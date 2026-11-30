# ADR 0008: pnpm trusts the lockfile locally; CI re-verifies it

- Status: accepted
- Date: 2026-10-30
- Refines: NFR-10 (supply chain) and NFR-01 (offline installs)
- Implemented in: `pnpm-workspace.yaml`, `.gitlab-ci.yml`

## Context

pnpm enforces `minimumReleaseAge: 20160` (14 days): no package version younger than two weeks is installed, which protects against freshly published malicious releases. To check the age of every locked package, pnpm needs the registry's metadata, and so the network. That conflicts with NFR-01: `make setup-offline` and air-gapped installs from a copied pnpm store must not need the registry.

## Decision

- `pnpm-workspace.yaml` sets `trustLockfile: true`. Entries that are already in `pnpm-lock.yaml` were checked against the release-age floor when they were added, so a local or offline `pnpm install --frozen-lockfile` does not check them again.
- CI does not trust the lockfile: the `.node` job installs with `pnpm install --frozen-lockfile --no-trust-lockfile`, so every entry is re-checked against the release-age floor on every pipeline.
- Together with `saveExact: true`, `engineStrict: true` and `allowBuilds` (install scripts denied unless listed), this keeps the lockfile the single, reviewed source of truth.

## Consequences

- Offline and air-gapped installs work from the pnpm store alone (runbook, section 3).
- A lockfile change that slips past review, for example one edited by hand to point at a younger release, is caught by CI, not on the developer's machine. Lockfile changes must therefore go through CI before merge.
- `pnpm audit` (advisories) still needs the network and runs in CI only (`make audit`).
- The uv side has the equivalent through `exclude-newer` in `pyproject.toml`, with named exceptions for security fixes in `[tool.uv.exclude-newer-package]`.

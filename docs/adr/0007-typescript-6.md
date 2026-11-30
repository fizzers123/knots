# ADR 0007: TypeScript 6, not TypeScript 7

- Status: accepted
- Date: 2026-10-30
- Refines: backlog section 3 ("TypeScript strict, Node 22 LTS"), which names no version

## Context

TypeScript 7 is the native (Go) port of the compiler. Choosing it promised much faster type checks. The TypeScript side of this repository, however, depends on tools that use the TypeScript compiler's JavaScript API:

- **typescript-eslint** runs the type-aware lint rules (`make lint`, ESLint with `typescript-eslint`). Version 8.71.2, the one in the lockfile, declares the peer dependency `typescript >=4.8.4 <6.1.0`. It does not support TypeScript 7.
- **orval** and **msw** (and through msw, Vitest) are resolved against TypeScript 6.0.3 in the lockfile.

The supply-chain rules (NFR-10) also hold back any release younger than 14 days (`minimumReleaseAge` in `pnpm-workspace.yaml`), and the bank prefers versions that the tool ecosystem already supports.

## Decision

Use `typescript` 6.0.3, pinned exactly in the root `package.json`, for `tsc --noEmit` (`make ts-typecheck`), ESLint and the build.

## Consequences

- One compiler for type checks and linting, with no unsupported-version warnings and no second toolchain.
- Type checks are slower than they would be with the native compiler. That is acceptable at the size of `apps/web`.
- Revisit once typescript-eslint supports TypeScript 7 and that release is older than the release-age floor. The change is then a lockfile update plus `make check`.

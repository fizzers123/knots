# ADR 0011: Jupyter notebook flows for the data flow

- Status: accepted
- Amended by: ADR 0021 (accepted 2026-11-05, `docs/adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md`). Flow stages become layers of a capability, and the flows move into `capabilities/<capability>/` as Silver, Decide and Enrich notebooks that continue their history (`docs/history/notebooks/NOTEBOOKS_BACKLOG.md` ND10, ND13). The life cycle of this ADR stays unchanged and applies to every notebook
- Date: 2026-10-30
- Decided in: `docs/history/knots/KNOTS_BACKLOG.md`, decision D3
- Implemented in: KN-002 (contracts), KN-003 (policy), KN-014 (execution, SDK, git repository, tests, TEST and PROD, CI job), KN-025 (flows UI), KN-031 (local authoring), KN-033 (threat model)
- Does not change: the response playbooks of VS-022 (isolate, block, purge), which stay as they are

## Context

Before a signal reaches an analyst, it passes several steps: KNOTS **ingests** it from a source, **normalises** it into a `Signal`, **enriches** it (for example with the service and owner from the CMDB), **correlates** it with other signals and work items, and **routes** it to a team. In the first build these steps were Python code in the worker, one normaliser per source. Every new source or field change needed a developer and a release.

Banks add and change sources all the time: a new DLP gateway, a changed Sentinel schema, a sector feed. The people who know these sources are the platform admins and detection engineers, and they already use Python and Jupyter. A notebook is both the code and its explanation, and it is easy to try on a sample batch.

Notebooks are still code, though, and these ones handle every signal the bank receives, including client data (CID) in alerts and reported mails. Two risks have to be contained:

- **Business data reaching people who should not see it.** Platform admins write flows, but NFR-04 gives them no business data by default.
- **A wrong or malicious flow quietly changing what the SOC sees**, for example by dropping or rewriting signals. That would blind detection without anyone noticing.

## Decision

A **flow** is a parameterised Jupyter notebook for **one step of the data flow**, at one stage: `ingest`, `normalise`, `enrich`, `correlate` or `route`, usually for one source. Each flow lives in `flows/<name>/` as `flow.ipynb` with its test `test_flow.py`.

Flows are **not** response playbooks. They never act on a product, a device or a work item. Response playbooks for analysts (isolate a device, block an IP, purge a mail) stay as built in VS-022, with their actions, dry runs and approvals. Automations run those response playbooks, never flows.

### Who writes, deploys and promotes

- **Only `platform_admin` writes, deploys and promotes flows.** Analysts cannot change flows (segregation of duties between the people who build the pipeline and the people who work its output). `soc_lead` can read flows and their run metrics.
- **Another platform admin promotes every version to PROD.** The promoter is never the author of the commit (NFR-05), never anyone who committed to the flow since the version in PROD (a small commit on top of someone else's change must not let that someone promote it), and never whoever deployed the version to TEST. Every such contributor must be a platform admin; a commit by an author who maps to nobody blocks promotion (KN-014 security review H1; policy facts and database CHECKs). Syncing, deploying to TEST, promoting, enabling and disabling are audited.
- Admins write and test flows on **synthetic data only**. In PROD they see **run metrics, never record contents**: input count, output count, rejected count, duration, status and an error summary without values.

### Versions are git commits

- Flows are **versioned in git**. Each commit that changes a flow's notebook or test is a **flow version**, identified by its `commitSha` and branch, with the SHA-256 of the notebook and of the test at that commit.
- KNOTS reads git through a **`FlowRepository` interface**. For now the only implementation is local: a git repository at a configured path (in the demo, `flows/`), read with plain `git` commands (commits, author, changed files). A **sync** registers new commits as versions. A GitLab implementation can replace it later without changing the rest.
- The author of a version is the commit's author, mapped to a KNOTS user. A commit whose author does not map to a platform admin cannot be promoted. The local mock trusts the author that git records; with GitLab, the identity comes from the verified pusher or a signed commit, which is required before production.
- The worker reads the notebook and the test **from the commit**, not from a working copy, and checks both hashes before every run. Local edits never run.

### TEST and PROD

- Flows have two environments of their own: **TEST** and **PROD**. They are stages of the KNOTS pipeline, not the DEV, TEST and PROD of a service instance (ADR 0013).
- A platform admin **deploys** a commit to TEST. There it runs on the TEST pipeline with **synthetic batches only**, never with data from a source.
- **Another platform admin promotes** the commit from TEST to PROD. Promotion needs a passing test report at 100% coverage for exactly that commit, and the version's last TEST pipeline run must have succeeded without a rejected record (KN-014 review M3, checked by the policy and a database trigger).
- **PROD runs only the promoted version** of each enabled flow. Promoting a newer commit replaces it, and the previous PROD version is retired. A rollback is the promotion of an older commit, with the same rules.
- A changed notebook or test is a new commit. It does not run in PROD until it has been deployed to TEST and promoted again.
- Status: `draft` (registered by the sync), `tested` (test passed at 100% coverage), `in_test`, `in_prod` and `retired`. A version also records its `environment` (`none`, `TEST` or `PROD`), `promotedBy` and `promotedAt`. A version whose test fails stays `draft`. It may still be deployed to TEST to debug on synthetic batches, but never promoted.
- A flow can be enabled and disabled, and both are audited.

### Every flow has a test that covers all of its code

- Each flow has `flows/<name>/test_flow.py`: pytest with synthetic fixtures, running the notebook end to end through the SDK.
- The sync runs the test for every new commit **in the same sandbox as the pipeline runs** and measures **line coverage over every code cell** of the notebook.
- **A version can be promoted only with a passing test and 100% line coverage.** Coverage exclusions (`# pragma: no cover` and similar) are not honoured in flow notebooks.
- The test report (passed, tests run, coverage percent, when it ran) is stored with the **commit and the SHA-256 of both the notebook and the test file**. The promoter reviews the diff, the test and the report.
- **CI runs every flow's test** with the coverage gate on every merge to `main` (job `flows:test` in `.gitlab-ci.yml`), and `make check` runs them too. A change to the SDK or the contracts that breaks a flow fails the build.
- Full coverage proves that every line ran on test data. It does not prove the flow is right, so the promoter's review stays necessary.

### Execution

- The worker runs a flow with `nbclient` in a **separate kernel process**. It does not use a Jupyter server, and the product ships none.
- The input batch goes in through the SDK, and records come out through the SDK.
- **Timeout** per cell and per run, and a **memory limit** on the kernel process. When either is exceeded, the kernel is killed and the run fails. The worker keeps running.
- **No network.** The kernel runs without network access, in its own network namespace or a container without a network. The SDK talks to the worker over a local socket that is passed in. If the worker cannot set up this isolation, it does not start the run (fail closed).
- **No secrets.** The kernel starts with an empty environment plus an allowlist: the SDK socket path, a run token, locale and a temporary working directory. No `VIBESOAR_*` variable, database URL or connector credential reaches it (NFR-08). The run token is bound to the run, the flow version and the environment, allows only SDK calls and ends with the run.
- **No actions.** The SDK has no call that acts on a product or a work item, and the kernel has no credentials or network to try.
- Parameters are injected after the cell tagged `parameters` (the papermill convention). Each value is validated against the flow's parameter schema and written as a JSON literal that is parsed in the kernel, never pasted into code by string formatting.

### The SDK is the only way in and out

- **Input:** `knots.batch()` returns the input batch for this run.
- **Output:** `knots.emit_signal()`, `knots.emit_entity()` and `knots.emit_context_section()`.
- **Lookups:** read-only access to the inventory and the entity graph, **scoped to the run** (KN-014 review H2): only the entities the batch names and at most one hop further, a service only after a host lookup returned it, nothing above the run's classification cap (`internal` in TEST, the flow's declared `maxClassification` in PROD). TEST runs never read the database: they get a synthetic inventory and graph.
- Nothing else: no ticket writes, no actions, no connector calls.
- The worker validates **every emitted record with the contract models** (Pydantic) before it reaches the store. A record that breaks the schema is **rejected and counted**, never stored. The signal store's rules (ADR 0013) still apply after a flow: duplicates and suppressions are counted, never dropped silently.

### No record contents for admins

- The executed notebook is **not** stored, because its outputs would contain the records. A run keeps only its metrics and an error summary.
- The error summary names the exception type (a built-in exception or the SDK's; any other class is `Error`, since a flow could name a class after a value), the cell and the line, never the values involved. Rejection codes a flow reports come from a fixed catalog, and field names must be keys of the item itself. Kernel output and tracebacks go nowhere: not into the application logs (NFR-07, NFR-15), and not into the run record.
- A notebook shown in the UI is the committed version with outputs cleared, rendered read-only and sanitized (outputs only as text or raster images, no scripts, NFR-11).

### Authoring

- JupyterLab exists **only as a local authoring container** (`make notebooks`, KN-031): bound to `127.0.0.1`, with token authentication, the SDK against synthetic batches and the mock connectors, and offline with wheels from the wheelhouse.
- It has a template flow (notebook plus test). `make flow-test NAME=<flow>` runs a flow's test with coverage, as the sync and CI do. The author then commits, deploys to TEST and asks another admin to promote.

## Consequences

- New sources and field changes become an admin task with a review, not a release. The shipped flows replace the Python normalisers of the mock sources (KN-013) and add the CMDB enrichment (KN-012).
- The pipeline that feeds the SOC has the same controls as code: git history, two people, a test with full coverage in CI, a TEST stage before PROD, hashes and an audit trail. Auditors can trace every PROD run to a commit, its author, its promoter and its test report.
- Git is the source of truth for flow code; the KNOTS database holds the version records, test reports, promotions and runs. The `FlowRepository` interface keeps GitLab (or another git server) a later, contained change. Until then the local mock trusts the author that git records, which is acceptable for the demo only.
- **The main residual risk is a flow that hides signals.** A flow that drops or rewrites records looks like a healthy flow with fewer outputs. Countermeasures:
  - the promoter reviews the diff, the test and the code, and the version ran in TEST first
  - the source dashboard compares input, output and rejected counts per flow, and the signal counts per source (ADR 0013), so a sudden drop is visible
  - `soc_lead` reads flows and metrics independently of the admins
  - every commit is in git, and every deployment, promotion, enable and disable is audited

  KN-033 records this in the threat model.

- **Residual risks after the KN-014 security review:**
  - A test can tamper with pytest or coverage from inside its own sandboxed process and fake its report. The promoter reviews the test as well as the notebook, the version must run cleanly on the TEST pipeline, and CI runs the test independently on every merge to `main`.
  - The seccomp filter is a deny list over a default allow; scheduling and priority calls on other tasks are answered without effect rather than refused (libzmq treats an error as fatal). An allow list is a later hardening step.
  - The local git mock trusts the author and committer addresses git records; whoever can write to the configured repository (an admin-owned path, mounted read only into the containers) can pose as any author. GitLab with verified pushers or signed commits closes this before production.
  - Abstract Unix sockets a kernel binds are reachable from outside the sandbox; the kernel itself cannot connect out (no `connect`), and run mode requires Landlock ABI 6 or later.
- A flow could try to smuggle data out through its emitted records. Those records are stored under row level security and shown only to the teams who may read them, never to admins. The error summary carries no values, so it is not a channel either.
- Admins debug on synthetic data only. A production problem that synthetic data does not reproduce needs an analyst, who may see the records, to describe it. That is the intended price of segregation of duties.
- The worker gains `nbclient`, `nbformat`, `ipykernel` and `coverage` as dependencies (NFR-10: pinned, in the SBOM, audited). Starting a kernel adds about a second to each run, so flows work on batches, not single records.
- Notebook JSON makes noisy diffs. The UI shows a diff by cell between commits, with TEST and PROD side by side (KN-025).
- Two platform admins are needed to change PROD, so the demo realm has `admin2` next to `admin1` (KN-003).

## Alternatives considered

- **A low-code pipeline builder** (boxes and arrows in the browser). Rejected: it is a large UI to build and secure, it still needs a code step for any unusual source format, and its changes are hard to review and test.
- **Normalisers as Python modules in the worker**, as in the first build. They are tested and reviewed, but every change needs a developer and a release. Flows keep the review and the tests and remove the release.
- **Notebooks as analyst response playbooks**, the first draft of D3. Rejected: notebooks that act on products put author code next to credentials and destructive actions, and the YAML playbooks of VS-022 already cover isolate, block and purge with dry runs and approvals. Notebooks fit the data flow better, where nothing is acted on.
- **Papermill or a Jupyter server (Jupyter Server, Enterprise Gateway) inside the product.** Rejected: a Jupyter server is a remote code execution service by design, with its own authentication that does not know Keycloak, MFA or the policy. Papermill as a library adds engines and dependencies the worker does not need. KNOTS keeps only papermill's `parameters` cell convention and runs the kernel itself with `nbclient`, so it controls the process, the environment and the limits.
- **Versions uploaded into the KNOTS database**, approved in place, without git. Rejected: banks expect pipeline code in version control with history, branches and CI, and a database upload duplicates what git already does well.
- **Calling GitLab directly now.** Deferred: the demo must run offline without a GitLab server (NFR-01). The `FlowRepository` interface keeps the switch small.
- **One environment, approval in place.** Rejected: running a new version first on the TEST pipeline with synthetic batches catches errors that a unit test misses, without touching PROD data.
- **A test without a coverage threshold, or a lower one (for example 80%).** Rejected: flows are short, and an untested branch in a normaliser is exactly where a signal gets lost. 100% line coverage is cheap to reach for code of this size.

# Lint rules

Generated from `packages/knots-sdk/src/knots/lint/` by `uv run vs-lint catalog`. Do not edit
it by hand: `uv run vs-lint catalog --check` and
`packages/knots-sdk/tests/lint/test_catalog.py` fail when this file and the rules disagree.

Every rule has an id (`KL-<n>` for content rules, `VL-<n>` for repository rules, `BL-<n>`
for a bank's own rules), a severity and a title. Its message says what is wrong, what to
write instead and where a good example is, and never quotes a value of the content.

- **blocking**: refuses promotion to PROD. Only an audited waiver lifts a waivable one (a
  second approver, a reason, an expiry, one rule at one location of one content hash).
  The rules marked *not waivable* are the structural floor: the kernel does not load
  content with such a finding, so no waiver lifts them.
- **warning**: shown in the editor, on the capability page and on the promotion card;
  never blocks.
- **guaranteed by design**: the platform refuses the wrong choice itself, so there is no
  check and no example; the entry names the test that proves the refusal.

A repository rule (`VL-<n>`, `packages/lint/`) checks KNOTS's own code: a blocking one
fails `make lint`.

**A repeated mistake becomes a rule** (AN-077). When a reviewer (a person or the
orchestrator) refuses the same pattern a second time, the fix is a rule, not a note: the
reviewer writes it, with a bad and a good example and their tests, and its entry's
`Source` names the review it came from, an issue id. A finding's message is the
instruction: follow the fix it names, never suppress it. An inline suppression names
exactly the rule it silences and a reason (`# noqa: S603 <reason>`,
`// eslint-disable-next-line <rule> -- <reason>`); one that names no rule is refused, and a
suppression is never added to make an existing finding pass. `make lint` prints the
suppressions per rule, so a growing number shows in review.

Check content with `uv run vs-lint check <notebook.ipynb | flow folder | script.py |
playbook.yaml | rule.yaml> ...` (exit 0 clean, 1 blocking findings, 2 usage error).

| Rule | Severity | Title | Applies to |
|---|---|---|---|
| [KL-1](#kl-1-the-code-is-not-plain-python) | blocking, not waivable | The code is not plain Python | notebook, legacy flow, action script |
| [KL-2](#kl-2-an-import-outside-the-allowed-modules) | blocking, not waivable | An import outside the allowed modules | notebook, legacy flow, action script |
| [KL-3](#kl-3-an-import-of-a-platform-module-of-the-sdk) | blocking, not waivable | An import of a platform module of the SDK | notebook, legacy flow, action script |
| [KL-4](#kl-4-a-stage-that-is-retired-for-new-flows) | blocking, not waivable | A stage that is retired for new flows | notebook, legacy flow |
| [KL-5](#kl-5-metadataknots-is-not-a-notebook-declaration) | blocking, not waivable | metadata.knots is not a notebook declaration | notebook |
| [KL-6](#kl-6-the-file-name-and-metadataknotskind-disagree) | blocking, not waivable | The file name and metadata.knots.kind disagree | notebook |
| [KL-7](#kl-7-a-request-is-not-named-by-a-string-literal) | blocking, not waivable | A request is not named by a string literal | notebook |
| [KL-8](#kl-8-a-request-that-metadataknotsrequests-does-not-declare) | blocking, not waivable | A request that metadata.knots.requests does not declare | notebook |
| [KL-9](#kl-9-knotsread-of-a-dataset-that-metadataknotsinputs-does-not-declare) | blocking, not waivable | knots.read of a dataset that metadata.knots.inputs does not declare | notebook |
| [KL-10](#kl-10-knotsemit-to-a-dataset-that-metadataknotsoutputs-does-not-declare) | blocking, not waivable | knots.emit to a dataset that metadata.knots.outputs does not declare | notebook |
| [KL-11](#kl-11-the-file-is-not-a-notebook-or-a-script) | blocking, not waivable | The file is not a notebook or a script | notebook, legacy flow, action script |
| [KL-12](#kl-12-a-secret-like-literal-in-the-code) | blocking | A secret-like literal in the code | notebook, legacy flow, action script |
| [KL-13](#kl-13-an-ip-domain-or-hash-literal-in-code-that-acts-or-decides) | blocking | An IP, domain or hash literal in code that acts or decides | notebook, legacy flow, action script |
| [KL-14](#kl-14-a-request-inside-a-loop-that-has-no-end) | blocking | A request inside a loop that has no end | notebook, legacy flow, action script |
| [KL-15](#kl-15-data-written-to-the-log-with-print) | blocking | Data written to the log with print | notebook, legacy flow, action script |
| [KL-16](#kl-16-an-error-swallowed-by-a-broad-except) | blocking | An error swallowed by a broad except | notebook, legacy flow, action script |
| [KL-17](#kl-17-code-built-and-run-at-run-time) | blocking | Code built and run at run time | notebook, legacy flow, action script |
| [KL-18](#kl-18-a-sleep-in-content) | warning | A sleep in content | notebook, legacy flow, action script |
| [KL-19](#kl-19-a-function-too-long-or-blocks-nested-too-deep) | warning | A function too long or blocks nested too deep | notebook, legacy flow, action script |
| [KL-20](#kl-20-a-finding-of-ruffs-security-and-bug-rules) | warning | A finding of ruff's security and bug rules | notebook, legacy flow, action script |
| [KL-21](#kl-21-a-high-or-critical-action-step-without-an-approval) | blocking | A high or critical action step without an approval | playbook |
| [KL-22](#kl-22-a-blast-radius-that-is-not-a-configured-limit) | blocking, not waivable | A blast radius that is not a configured limit | playbook |
| [KL-23](#kl-23-a-step-that-can-never-run) | blocking | A step that can never run | playbook |
| [KL-24](#kl-24-an-input-or-configuration-value-that-no-step-uses) | warning | An input or configuration value that no step uses | playbook |
| [KL-25](#kl-25-a-branch-that-no-case-of-the-response-suite-runs) | warning | A branch that no case of the response suite runs | playbook |
| [KL-26](#kl-26-a-detection-rule-without-a-level) | blocking | A detection rule without a level | notebook, legacy flow, detection rule |
| [KL-27](#kl-27-a-detection-rule-without-an-attck-technique-tag) | blocking | A detection rule without an ATT&CK technique tag | notebook, legacy flow, detection rule |
| [KL-28](#kl-28-a-detection-rule-without-a-test) | blocking | A detection rule without a test | notebook, legacy flow, detection rule |
| [KL-29](#kl-29-a-bare--wildcard-on-a-whole-field) | warning | A bare * wildcard on a whole field | notebook, legacy flow, detection rule |
| [KL-30](#kl-30-the-rules-parameter-and-rulesyaml-differ) | blocking | The rules parameter and rules/*.yaml differ | notebook, legacy flow |
| [KL-31](#kl-31-the-yaml-is-not-plain-data) | blocking, not waivable | The YAML is not plain data | playbook, detection rule |
| [KL-32](#kl-32-a-destructive-action-without-a-dry-run-preview-before-it) | guaranteed by design | A destructive action without a dry-run preview before it | playbook |
| [KL-33](#kl-33-a-comment-that-is-not-a-workaround-or-an-external-dependency) | warning | A comment that is not a workaround or an external dependency | notebook, legacy flow, action script, playbook, detection rule |
| [VL-1](#vl-1-a-comment-in-the-repositorys-code) | blocking | A comment in the repository's code | repository code: Python, TypeScript, JavaScript |
| [VL-2](#vl-2-a-ui-string-outside-the-i18n-catalog) | blocking | A UI string outside the i18n catalog | apps/web/src, except tests (`*.test.ts(x)`, `test/`) and the MSW dev handlers |
| [VL-3](#vl-3-an-absolute-url-in-the-web-app) | blocking | An absolute URL in the web app | apps/web/src, except tests (`*.test.ts(x)`, `test/`) and the MSW dev handlers |
| [VL-4](#vl-4-an-absolute-url-in-the-api-or-the-worker) | blocking | An absolute URL in the API or the worker | apps/api/src and apps/worker/src |
| [VL-5](#vl-5-an-import-across-an-architecture-boundary) | blocking | An import across an architecture boundary | apps/, packages/connectors-mock, the lint engine of knots-sdk |
| [VL-6](#vl-6-the-web-app-talks-to-the-api-around-contracts-ts) | blocking | The web app talks to the API around contracts-ts | apps/web/src, except tests (`*.test.ts(x)`, `test/`) and the MSW dev handlers |
| [VL-7](#vl-7-a-contract-model-without-camelcase-json) | blocking | A contract model without camelCase JSON | packages/contracts/src |
| [VL-8](#vl-8-a-changing-route-that-writes-no-audit-record-and-no-activity-entry) | blocking | A changing route that writes no audit record and no activity entry | the contract routes (packages/contracts) and their handlers in apps/api/src |
| [VL-9](#vl-9-generated-code-edited-by-hand) | blocking | Generated code edited by hand | packages/contracts-ts/src/generated, packages/contracts/openapi.json |
| [VL-10](#vl-10-sql-built-from-strings-tls-verification-off-or-html-outside-the-sanitizer) | blocking | SQL built from strings, TLS verification off, or HTML outside the sanitizer | Python and TypeScript outside tests (`tests/`, `test/`, `*.test.ts(x)`), as Semgrep scans |
| [VL-11](#vl-11-a-private-value-of-the-owners-site-in-the-repository) | blocking | A private value of the owner's site in the repository | every file git would publish (tracked, and untracked but not ignored): its content, its path and a symlink's target |

## KL-1 The code is not plain Python

- Severity: blocking, not waivable
- Applies to: notebook, legacy flow, action script
- Origin: ADR 0011 (flow notebooks), K12 (action scripts)
- Source: AN-070
- Example: [`capabilities/detection/silver/silver-defender-xdr.ipynb`](../capabilities/detection/silver/silver-defender-xdr.ipynb)
- Example (action script): [`scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py`](../scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py)

**Why.** The sandbox compiles every code cell as Python and has no shell; a magic or a shell escape would only fail at run time, in PROD.

**What to write instead.** Write plain Python 3.13 and fix the syntax error at the line named: no IPython %magic and no !shell line, because the sandbox runs the cells as one Python file without a shell.

Bad:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

Cell 0:

```python
%pip install requests
```

Cell 1:

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

Good:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

## KL-2 An import outside the allowed modules

- Severity: blocking, not waivable
- Applies to: notebook, legacy flow, action script
- Origin: ADR 0011 (knots.notebook.ALLOWED_IMPORTS), K12 (script ALLOWED_MODULES)
- Source: AN-070
- Example: [`capabilities/detection/silver/silver-defender-xdr.ipynb`](../capabilities/detection/silver/silver-defender-xdr.ipynb)
- Example (action script): [`scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py`](../scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py)

**Why.** Content may use the SDK, Pydantic and pure standard library modules only; the sandbox refuses the rest at run time, so the lint says it at the edit.

**What to write instead.** Import only the modules the message lists. Read data with knots.read and knots.fetch (a script with ctx.request) instead of a client library: the sandbox has no network, file system or process.

Bad:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

Cell 0:

```python
import socket
```

Cell 1:

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

Good:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

## KL-3 An import of a platform module of the SDK

- Severity: blocking, not waivable
- Applies to: notebook, legacy flow, action script
- Origin: ADR 0021 (knots.notebook.FORBIDDEN_KNOTS)
- Source: AN-070
- Example: [`capabilities/detection/silver/silver-defender-xdr.ipynb`](../capabilities/detection/silver/silver-defender-xdr.ipynb)
- Example (action script): [`scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py`](../scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py)

**Why.** The host modules (knots.notebook.FORBIDDEN_KNOTS) run the sandbox, the tests and the kernel; content that imports them could reach past its declaration.

**What to write instead.** Use the public SDK only: import knots in a notebook (from knots.act import action in an Act notebook, from knots.connector import ActionContext in a script). knots.sandbox, knots.testing, knots.kernel and the other host modules are platform code.

Bad:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

Cell 0:

```python
from knots.testing import run_flow
```

Cell 1:

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

Good:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

## KL-4 A stage that is retired for new flows

- Severity: blocking, not waivable
- Applies to: notebook, legacy flow
- Old codes: `stage_retired`
- Origin: ADR 0019, LAYERS L2
- Source: AN-070
- Example: [`flows/defender-xdr/flow.ipynb`](../flows/defender-xdr/flow.ipynb)

**Why.** The sync refuses a new flow with a retired stage (stage_retired).

**What to write instead.** Set metadata.knots.stage to normalise: ingest is Silver, like normalise.

Bad:

`metadata.knots`:

```json
{"name": "Defender XDR", "stage": "ingest", "sourceId": "defender-xdr"}
```

```python
import knots
```

Good:

`metadata.knots`:

```json
{"name": "Defender XDR", "stage": "normalise", "sourceId": "defender-xdr"}
```

```python
import knots
```

## KL-5 metadata.knots is not a notebook declaration

- Severity: blocking, not waivable
- Applies to: notebook
- Origin: NB-010, ADR 0021
- Source: NB-010
- Example: [`capabilities/detection/silver/silver-defender-xdr.ipynb`](../capabilities/detection/silver/silver-defender-xdr.ipynb)

**Why.** The declaration is what the kernel enforces (requests, inputs, outputs); a notebook without a valid one cannot be checked or run.

**What to write instead.** Correct the metadata path the message names to the form of vibesoar_contracts.notebooks.NotebookMeta: kind, capability, source, inputs, outputs, requests.

Bad:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "marketing", "source": "defender-xdr"}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

Good:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

## KL-6 The file name and metadata.knots.kind disagree

- Severity: blocking, not waivable
- Applies to: notebook
- Old codes: `kind_mismatch`
- Origin: NB-010, ADR 0021 ND14 and ND15
- Source: NB-010
- Example: [`capabilities/detection/silver/silver-defender-xdr.ipynb`](../capabilities/detection/silver/silver-defender-xdr.ipynb)

**Why.** The sync, the capability page and the promotion read the kind from the file name; a name that says another kind would mislabel the notebook.

**What to write instead.** Rename the file to the name the message gives, or set metadata.knots.kind to the kind its prefix says (bronze-, silver-, gold, decide-, act-, enrich-).

Bad:

File `bronze-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

Good:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

## KL-7 A request is not named by a string literal

- Severity: blocking, not waivable
- Applies to: notebook
- Old codes: `request_name_not_literal`
- Origin: NB-010 (request_name_not_literal)
- Source: NB-010
- Example: [`capabilities/detection/bronze/bronze-defender-xdr.ipynb`](../capabilities/detection/bronze/bronze-defender-xdr.ipynb)

**Why.** The lint and the review can only check a request they can see: a name built at run time could reach any request of the source.

**What to write instead.** Call the SDK directly with the request name as a string literal: knots.fetch("alerts", since=since), or ctx.request("action") in an Act notebook. Import the SDK as import knots, never with *, and never pass knots or knots.fetch on.

Bad:

File `bronze-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "bronze_intake", "capability": "detection", "source": "defender-xdr", "requests": {"alerts": {}}}
```

```python
import knots

name = "alerts"
alerts = knots.fetch(name)
```

Good:

File `bronze-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "bronze_intake", "capability": "detection", "source": "defender-xdr", "requests": {"alerts": {}}}
```

```python
import knots

alerts = knots.fetch("alerts", since=knots.cursor())
```

## KL-8 A request that metadata.knots.requests does not declare

- Severity: blocking, not waivable
- Applies to: notebook
- Old codes: `request_undeclared`
- Origin: NB-010 (request_undeclared)
- Source: NB-010
- Example: [`capabilities/detection/bronze/bronze-defender-xdr.ipynb`](../capabilities/detection/bronze/bronze-defender-xdr.ipynb)

**Why.** The kernel refuses an undeclared request at run time (request_undeclared).

**What to write instead.** Call one of the declared requests the message lists, or declare the request in metadata.knots.requests (the source's reviewers see the declaration).

Bad:

File `bronze-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "bronze_intake", "capability": "detection", "source": "defender-xdr", "requests": {"alerts": {}}}
```

```python
import knots

evidence = knots.fetch("evidence")
```

Good:

File `bronze-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "bronze_intake", "capability": "detection", "source": "defender-xdr", "requests": {"alerts": {}}}
```

```python
import knots

alerts = knots.fetch("alerts", since=knots.cursor())
```

## KL-9 knots.read of a dataset that metadata.knots.inputs does not declare

- Severity: blocking, not waivable
- Applies to: notebook
- Old codes: `input_undeclared`
- Origin: NB-010 (input_undeclared)
- Source: NB-010
- Example: [`capabilities/ticketing/silver/silver-tenable.ipynb`](../capabilities/ticketing/silver/silver-tenable.ipynb)

**Why.** The kernel refuses an undeclared input at run time (input_undeclared).

**What to write instead.** Read one of the declared inputs the message lists, or declare the dataset in metadata.knots.inputs.

Bad:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.sentinel"):
    knots.emit("silver.signals", alert)
```

Good:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

## KL-10 knots.emit to a dataset that metadata.knots.outputs does not declare

- Severity: blocking, not waivable
- Applies to: notebook
- Old codes: `output_undeclared`
- Origin: NB-010 (output_undeclared)
- Source: NB-010
- Example: [`capabilities/ticketing/silver/silver-tenable.ipynb`](../capabilities/ticketing/silver/silver-tenable.ipynb)

**Why.** The kernel refuses an undeclared output at run time (output_undeclared).

**What to write instead.** Emit to one of the declared outputs the message lists, or declare the dataset in metadata.knots.outputs.

Bad:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.entities", alert)
```

Good:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

## KL-11 The file is not a notebook or a script

- Severity: blocking, not waivable
- Applies to: notebook, legacy flow, action script
- Origin: AN-070
- Source: AN-070
- Example: [`capabilities/detection/silver/silver-defender-xdr.ipynb`](../capabilities/detection/silver/silver-defender-xdr.ipynb)
- Example (action script): [`scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py`](../scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py)

**Why.** Content KNOTS cannot read cannot be checked, so it never passes.

**What to write instead.** Save a notebook as Jupyter's nbformat 4 JSON (at most 2 MiB and 500 cells), a script as UTF-8 text of at most 64 KiB.

Bad:

A file whose bytes are `'%%bash\n'`.

Good:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

## KL-12 A secret-like literal in the code

- Severity: blocking
- Applies to: notebook, legacy flow, action script
- Origin: AN-072, NFR-08; ruff S105, S106 and S107 raised to blocking
- Source: AN-072
- Example: [`capabilities/detection/bronze/bronze-defender-xdr.ipynb`](../capabilities/detection/bronze/bronze-defender-xdr.ipynb)
- Example (action script): [`scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py`](../scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py)

**Why.** A credential in content is stored in Git, in every content version and in the promotion's review; NFR-08 allows secrets only through the secrets provider.

**What to write instead.** Delete the literal and never write a credential into content: the broker attaches the source's credential from the secrets provider to every declared request (knots.fetch in a notebook, ctx.request in a script), so the code never sees it (NFR-08). Rotate a credential that was committed.

Bad:

File `bronze-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "bronze_intake", "capability": "detection", "source": "defender-xdr", "requests": {"alerts": {}}}
```

```python
import knots

api_token = "changeme"
alerts = knots.fetch("alerts", since=knots.cursor())
```

Good:

File `bronze-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "bronze_intake", "capability": "detection", "source": "defender-xdr", "requests": {"alerts": {}}}
```

```python
import knots

alerts = knots.fetch("alerts", since=knots.cursor())
```

## KL-13 An IP, domain or hash literal in code that acts or decides

- Severity: blocking
- Applies to: notebook, legacy flow, action script
- Origin: AN-072
- Source: AN-072
- Example: [`capabilities/ueba/decide/decide-sample-score.ipynb`](../capabilities/ueba/decide/decide-sample-score.ipynb)
- Example (action script): [`scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py`](../scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py)

**Why.** An indicator written into the code that acts blocks, isolates or scores the same value for every run, outside the ticket's evidence, and only a code change and a promotion remove it.

**What to write instead.** Take the value from the input or a parameter, never from the code: in a decide or act notebook read it from the item (knots.batch()) or the parameters cell (knots.parameters()); in a script from ctx.params. A list of networks or domains the bank maintains belongs in a parameter, where a run can override it and a review sees it.

Bad:

File `decide-sample-score.ipynb`, `metadata.knots`:

```json
{"kind": "decide", "capability": "ueba", "decisionPoint": "sample_score"}
```

```python
import knots

for item in knots.batch():
    if item.get("ip") == "203.0.113.47":
        knots.emit_verdict(str(item.get("id")), "malicious")
```

Good:

File `decide-sample-score.ipynb`, `metadata.knots`:

```json
{"kind": "decide", "capability": "ueba", "decisionPoint": "sample_score"}
```

```python
import knots

blocked = set(knots.parameters().get("blockedAddresses", []))
for item in knots.batch():
    if item.get("ip") in blocked:
        knots.emit_verdict(str(item.get("id")), "malicious")
```

## KL-14 A request inside a loop that has no end

- Severity: blocking
- Applies to: notebook, legacy flow, action script
- Origin: AN-072
- Source: AN-072
- Example: [`capabilities/detection/bronze/bronze-defender-xdr.ipynb`](../capabilities/detection/bronze/bronze-defender-xdr.ipynb)
- Example (action script): [`scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py`](../scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py)

**Why.** A request in an endless loop calls the product until the run's timeout: it uses the source's rate limit and the bank's quota, and seals the same items into Bronze again and again.

**What to write instead.** Page with the SDK's cursor instead of looping: one knots.fetch per tick with since=knots.cursor() (the broker follows the declared paging and the next tick continues), and in a script one ctx.request per item of ctx.params. Where a recursion is needed, give it a depth parameter that a guard checks and every call passes on as depth - 1.

Bad:

File `bronze-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "bronze_intake", "capability": "detection", "source": "defender-xdr", "requests": {"alerts": {}}}
```

```python
import knots

while True:
    alerts = knots.fetch("alerts", since=knots.cursor())
```

Good:

File `bronze-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "bronze_intake", "capability": "detection", "source": "defender-xdr", "requests": {"alerts": {}}}
```

```python
import knots

alerts = knots.fetch("alerts", since=knots.cursor())
```

## KL-15 Data written to the log with print

- Severity: blocking
- Applies to: notebook, legacy flow, action script
- Origin: AN-072, NFR-15
- Source: AN-072
- Example: [`capabilities/identity/silver/silver-active-directory.ipynb`](../capabilities/identity/silver/silver-active-directory.ipynb)
- Example (action script): [`scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py`](../scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py)

**Why.** The run's log is read by operators and shipped to the bank's log platform; a printed record would carry client data and indicators past the ticket's classification (NFR-07, NFR-15).

**What to write instead.** Delete the print. Report through the SDK with codes and field names only: in a notebook knots.skip(item.id, "<reason code>", fields=["<field name>"]) for an item that yields no record, in a script ctx.result(targets=..., message=..., data={<codes and counts>}). Never a value of the data (NFR-15).

Bad:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    print(alert)
    knots.emit("silver.signals", alert)
```

Good:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

## KL-16 An error swallowed by a broad except

- Severity: blocking
- Applies to: notebook, legacy flow, action script
- Origin: AN-072; ruff S110, S112 and B012 raised to blocking
- Source: AN-072
- Example: [`capabilities/identity/silver/silver-active-directory.ipynb`](../capabilities/identity/silver/silver-active-directory.ipynb)
- Example (action script): [`scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py`](../scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py)

**Why.** A swallowed error turns a failed request, a broken record or a refused action into a run that looks successful: the ticket shows nothing and no one retries.

**What to write instead.** Let the error raise, or catch only the errors you expect by name and handle each: knots.normalise.RejectedError or ValueError around one record (then knots.skip with its reason code), knots.connector.Unavailable or Refused around a request. A handler that cannot handle the error ends with raise.

Bad:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    try:
        knots.emit("silver.signals", alert)
    except Exception:
        pass
```

Good:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

## KL-17 Code built and run at run time

- Severity: blocking
- Applies to: notebook, legacy flow, action script
- Origin: AN-072; ruff S102 and S307 raised to blocking
- Source: AN-072
- Example: [`capabilities/detection/silver/silver-defender-xdr.ipynb`](../capabilities/detection/silver/silver-defender-xdr.ipynb)
- Example (action script): [`scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py`](../scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py)

**Why.** The lint's request and import checks and the four-eyes review read the code as written; a string run as code can call any request and import any module.

**What to write instead.** Write the code itself: a function per case and a dict from the case's name to the function instead of eval or exec, json.loads for data, and a plain import at the top for a module.

Bad:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    record = eval(alert["expression"])
    knots.emit("silver.signals", record)
```

Good:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

## KL-18 A sleep in content

- Severity: warning
- Applies to: notebook, legacy flow, action script
- Origin: AN-072
- Source: AN-072
- Example: [`capabilities/detection/bronze/bronze-defender-xdr.ipynb`](../capabilities/detection/bronze/bronze-defender-xdr.ipynb)
- Example (action script): [`scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py`](../scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py)

**Why.** A sleeping run holds a sandbox and a kernel while it does nothing, and a sleep the platform does not see cannot be bounded or cancelled.

**What to write instead.** Do not wait in a notebook: return, and the next tick continues from knots.cursor(). In a script call ctx.wait(seconds), which the worker bounds by the action's timeout.

Bad:

File `bronze-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "bronze_intake", "capability": "detection", "source": "defender-xdr", "requests": {"alerts": {}}}
```

```python
import time

import knots

time.sleep(30)
alerts = knots.fetch("alerts", since=knots.cursor())
```

Good:

File `bronze-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "bronze_intake", "capability": "detection", "source": "defender-xdr", "requests": {"alerts": {}}}
```

```python
import knots

alerts = knots.fetch("alerts", since=knots.cursor())
```

## KL-19 A function too long or blocks nested too deep

- Severity: warning
- Applies to: notebook, legacy flow, action script
- Origin: AN-072 (clean code, the user's decision 2 of 2026-11-23)
- Source: AN-072
- Example: [`capabilities/ueba/decide/decide-sample-score.ipynb`](../capabilities/ueba/decide/decide-sample-score.ipynb)
- Example (action script): [`scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py`](../scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py)

**Why.** Long functions and deep nesting are where agents and people both lose track of the case they are in; the four-eyes review of a promotion has to read them.

**What to write instead.** Split the step into named functions: one per thing the step does, each under 60 lines, and return early (or continue) instead of nesting another if. A name says what a block does better than a comment.

Bad:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    if alert:
        for entity in alert["entities"]:
            if entity:
                if entity.get("kind"):
                    if entity.get("id"):
                        knots.emit("silver.signals", alert)
```

Good:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

## KL-20 A finding of ruff's security and bug rules

- Severity: warning
- Applies to: notebook, legacy flow, action script
- Origin: AN-072; ruff 0.17.0 with --select S,B,ASYNC,SIM, run on the host by vs-lint check --ruff; S102, S105, S106, S107, S110, S112, S307 and B012 are blocking rules of their own (KL-12, KL-16, KL-17)
- Source: AN-072
- Example: [`capabilities/detection/silver/silver-defender-xdr.ipynb`](../capabilities/detection/silver/silver-defender-xdr.ipynb)
- Example (action script): [`scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py`](../scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py)

**Why.** Ruff's S, B, ASYNC and SIM rules find the mistakes agents repeat (a mutable default, a loop variable caught in a closure, a needless branch); the repository's own code passes them, and content should too. KL-33 counts a # noqa: <CODE> <reason> line as a suppression rather than a comment; whether it silences anything is this rule's business, and the fix here stays: rewrite the line, never add a noqa.

**What to write instead.** Read the rule the message names with uv run ruff rule <code> (offline) and rewrite the line the way it describes; never silence it with a noqa comment.

Bad:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots


def tagged(alert: knots.JsonObject, tags: list[str] = []) -> knots.JsonObject:
    tags.append("defender")
    return {**alert, "tags": tags}


for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", tagged(alert))
```

Good:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    knots.emit("silver.signals", alert)
```

## KL-21 A high or critical action step without an approval

- Severity: blocking
- Applies to: playbook
- Origin: AN-073
- Source: AN-073
- Example: [`apps/worker/src/vibesoar_worker/playbooks/library/credential-stealer-response.yaml`](../apps/worker/src/vibesoar_worker/playbooks/library/credential-stealer-response.yaml)

**Why.** A playbook can be started by an automation rule; the reviewer of the playbook must see where a person decides before a high or critical change, not only trust the approval floor of the action engine (NFR-05, NFR-16).

**What to write instead.** Put an approval step (type: approval) before the step on every path, or declare approvalFromRisk in the configuration (enum medium, high, critical) so the response domain's owners gate it. The action engine's own approval of the risk class stays on top of either.

Bad:

```yaml
id: isolate-device
version: 1
title: Isolate a device
appliesTo: [incident]
inputs:
  - {name: deviceId, title: Infected device, type: entity_id}
  - {name: otherDevices, title: Further devices, type: entity_ids, required: false}
configuration:
  schema:
    type: object
    additionalProperties: false
    required: [furtherDevicesLimit]
    properties:
      furtherDevicesLimit: {type: integer, minimum: 1, maximum: 5}
steps:
  - id: isolate-device
    type: action
    title: Isolate the device
    actionId: endpoint.isolate
    params: {deviceIds: ["{{ inputs.deviceId }}"], comment: "{{ ticket.id }}: contain"}
  - id: further-devices
    type: condition
    title: Further devices affected
    when: {var: inputs.otherDevices, op: not_empty}
    then:
      - id: isolate-further
        type: action
        title: Isolate the further devices
        actionId: endpoint.isolate
        blastRadius: "{{ config.furtherDevicesLimit }}"
        params: {deviceIds: "{{ inputs.otherDevices }}", comment: "{{ ticket.id }}: same"}
```

Actions: `endpoint.isolate` high destructive.

Scenario:

```yaml
suite: sample
cases:
  - id: one-device
    playbookId: isolate-device
    preview: {inputs: {deviceId: "device:laptop-zh-0412"}}
  - id: further-devices
    playbookId: isolate-device
    preview:
      inputs: {deviceId: "device:laptop-zh-0412", otherDevices: ["device:laptop-zh-0413"]}
```

Good:

```yaml
id: isolate-device
version: 1
title: Isolate a device
appliesTo: [incident]
inputs:
  - {name: deviceId, title: Infected device, type: entity_id}
  - {name: otherDevices, title: Further devices, type: entity_ids, required: false}
configuration:
  schema:
    type: object
    additionalProperties: false
    required: [approvalFromRisk, furtherDevicesLimit]
    properties:
      approvalFromRisk: {enum: [medium, high, critical]}
      furtherDevicesLimit: {type: integer, minimum: 1, maximum: 5}
steps:
  - id: isolate-device
    type: action
    title: Isolate the device
    actionId: endpoint.isolate
    params: {deviceIds: ["{{ inputs.deviceId }}"], comment: "{{ ticket.id }}: contain"}
  - id: further-devices
    type: condition
    title: Further devices affected
    when: {var: inputs.otherDevices, op: not_empty}
    then:
      - id: isolate-further
        type: action
        title: Isolate the further devices
        actionId: endpoint.isolate
        blastRadius: "{{ config.furtherDevicesLimit }}"
        params: {deviceIds: "{{ inputs.otherDevices }}", comment: "{{ ticket.id }}: same"}
```

Actions: `endpoint.isolate` high destructive.

Scenario:

```yaml
suite: sample
cases:
  - id: one-device
    playbookId: isolate-device
    preview: {inputs: {deviceId: "device:laptop-zh-0412"}}
  - id: further-devices
    playbookId: isolate-device
    preview:
      inputs: {deviceId: "device:laptop-zh-0412", otherDevices: ["device:laptop-zh-0413"]}
```

## KL-22 A blast radius that is not a configured limit

- Severity: blocking, not waivable
- Applies to: playbook
- Origin: FT-031, NFR-16
- Source: FT-031
- Example: [`apps/worker/src/vibesoar_worker/playbooks/library/credential-stealer-response.yaml`](../apps/worker/src/vibesoar_worker/playbooks/library/credential-stealer-response.yaml)

**Why.** The limit is the bank's to set within the code's ceiling (FT-031); a literal would hide it from the response domain. The playbook loader refuses it (PlaybookDefinition), so no waiver lifts it.

**What to write instead.** Write blastRadius: "{{ config.<name>Limit }}" and declare <name>Limit in the configuration schema as an integer with a minimum of 1 and a maximum at or below the action kind's ceiling.

Bad:

```yaml
id: isolate-device
version: 1
title: Isolate a device
appliesTo: [incident]
inputs:
  - {name: deviceId, title: Infected device, type: entity_id}
  - {name: otherDevices, title: Further devices, type: entity_ids, required: false}
configuration:
  schema:
    type: object
    additionalProperties: false
    required: [approvalFromRisk, furtherDevicesLimit]
    properties:
      approvalFromRisk: {enum: [medium, high, critical]}
      furtherDevicesLimit: {type: integer, minimum: 1, maximum: 5}
steps:
  - id: isolate-device
    type: action
    title: Isolate the device
    actionId: endpoint.isolate
    params: {deviceIds: ["{{ inputs.deviceId }}"], comment: "{{ ticket.id }}: contain"}
  - id: further-devices
    type: condition
    title: Further devices affected
    when: {var: inputs.otherDevices, op: not_empty}
    then:
      - id: isolate-further
        type: action
        title: Isolate the further devices
        actionId: endpoint.isolate
        blastRadius: 5
        params: {deviceIds: "{{ inputs.otherDevices }}", comment: "{{ ticket.id }}: same"}
```

Actions: `endpoint.isolate` high destructive.

Scenario:

```yaml
suite: sample
cases:
  - id: one-device
    playbookId: isolate-device
    preview: {inputs: {deviceId: "device:laptop-zh-0412"}}
  - id: further-devices
    playbookId: isolate-device
    preview:
      inputs: {deviceId: "device:laptop-zh-0412", otherDevices: ["device:laptop-zh-0413"]}
```

Good:

```yaml
id: isolate-device
version: 1
title: Isolate a device
appliesTo: [incident]
inputs:
  - {name: deviceId, title: Infected device, type: entity_id}
  - {name: otherDevices, title: Further devices, type: entity_ids, required: false}
configuration:
  schema:
    type: object
    additionalProperties: false
    required: [approvalFromRisk, furtherDevicesLimit]
    properties:
      approvalFromRisk: {enum: [medium, high, critical]}
      furtherDevicesLimit: {type: integer, minimum: 1, maximum: 5}
steps:
  - id: isolate-device
    type: action
    title: Isolate the device
    actionId: endpoint.isolate
    params: {deviceIds: ["{{ inputs.deviceId }}"], comment: "{{ ticket.id }}: contain"}
  - id: further-devices
    type: condition
    title: Further devices affected
    when: {var: inputs.otherDevices, op: not_empty}
    then:
      - id: isolate-further
        type: action
        title: Isolate the further devices
        actionId: endpoint.isolate
        blastRadius: "{{ config.furtherDevicesLimit }}"
        params: {deviceIds: "{{ inputs.otherDevices }}", comment: "{{ ticket.id }}: same"}
```

Actions: `endpoint.isolate` high destructive.

Scenario:

```yaml
suite: sample
cases:
  - id: one-device
    playbookId: isolate-device
    preview: {inputs: {deviceId: "device:laptop-zh-0412"}}
  - id: further-devices
    playbookId: isolate-device
    preview:
      inputs: {deviceId: "device:laptop-zh-0412", otherDevices: ["device:laptop-zh-0413"]}
```

## KL-23 A step that can never run

- Severity: blocking
- Applies to: playbook
- Origin: AN-073
- Source: AN-073
- Example: [`apps/worker/src/vibesoar_worker/playbooks/library/credential-stealer-response.yaml`](../apps/worker/src/vibesoar_worker/playbooks/library/credential-stealer-response.yaml)

**Why.** A step that cannot run is reviewed, approved and promoted for nothing, and usually means the condition is wrong: the step the author meant never runs.

**What to write instead.** Remove the branch, or compare with a value the field can have: a ticket type of appliesTo, a value of the configuration's enum, the status succeeded (or failed, for an action step with continueOnFailure) of a step that ran before; never the status of a condition, and never in with an empty list.

Bad:

```yaml
id: isolate-device
version: 1
title: Isolate a device
appliesTo: [incident]
inputs:
  - {name: deviceId, title: Infected device, type: entity_id}
  - {name: otherDevices, title: Further devices, type: entity_ids, required: false}
configuration:
  schema:
    type: object
    additionalProperties: false
    required: [approvalFromRisk, furtherDevicesLimit]
    properties:
      approvalFromRisk: {enum: [medium, high, critical]}
      furtherDevicesLimit: {type: integer, minimum: 1, maximum: 5}
steps:
  - id: isolate-device
    type: action
    title: Isolate the device
    actionId: endpoint.isolate
    params: {deviceIds: ["{{ inputs.deviceId }}"], comment: "{{ ticket.id }}: contain"}
  - id: further-devices
    type: condition
    title: Further devices affected
    when: {var: ticket.type, op: equals, value: firewall_change}
    then:
      - id: isolate-further
        type: action
        title: Isolate the further devices
        actionId: endpoint.isolate
        blastRadius: "{{ config.furtherDevicesLimit }}"
        params: {deviceIds: "{{ inputs.otherDevices }}", comment: "{{ ticket.id }}: same"}
```

Actions: `endpoint.isolate` high destructive.

Good:

```yaml
id: isolate-device
version: 1
title: Isolate a device
appliesTo: [incident]
inputs:
  - {name: deviceId, title: Infected device, type: entity_id}
  - {name: otherDevices, title: Further devices, type: entity_ids, required: false}
configuration:
  schema:
    type: object
    additionalProperties: false
    required: [approvalFromRisk, furtherDevicesLimit]
    properties:
      approvalFromRisk: {enum: [medium, high, critical]}
      furtherDevicesLimit: {type: integer, minimum: 1, maximum: 5}
steps:
  - id: isolate-device
    type: action
    title: Isolate the device
    actionId: endpoint.isolate
    params: {deviceIds: ["{{ inputs.deviceId }}"], comment: "{{ ticket.id }}: contain"}
  - id: further-devices
    type: condition
    title: Further devices affected
    when: {var: inputs.otherDevices, op: not_empty}
    then:
      - id: isolate-further
        type: action
        title: Isolate the further devices
        actionId: endpoint.isolate
        blastRadius: "{{ config.furtherDevicesLimit }}"
        params: {deviceIds: "{{ inputs.otherDevices }}", comment: "{{ ticket.id }}: same"}
```

Actions: `endpoint.isolate` high destructive.

Scenario:

```yaml
suite: sample
cases:
  - id: one-device
    playbookId: isolate-device
    preview: {inputs: {deviceId: "device:laptop-zh-0412"}}
  - id: further-devices
    playbookId: isolate-device
    preview:
      inputs: {deviceId: "device:laptop-zh-0412", otherDevices: ["device:laptop-zh-0413"]}
```

## KL-24 An input or configuration value that no step uses

- Severity: warning
- Applies to: playbook
- Origin: AN-073
- Source: AN-073
- Example: [`apps/worker/src/vibesoar_worker/playbooks/library/credential-stealer-response.yaml`](../apps/worker/src/vibesoar_worker/playbooks/library/credential-stealer-response.yaml)

**Why.** An analyst fills an input and a response owner sets a value believing they change the run; one that nothing reads is a mistake or dead weight. Playbooks have no outputs; a step's status is read through steps.<id>.status.

**What to write instead.** Remove the input or the configuration value, or use it in a step as {{ inputs.<name> }} or {{ config.<name> }}. approvalFromRisk and excludedServiceTiers are read by the engine and always count as used.

Bad:

```yaml
id: isolate-device
version: 1
title: Isolate a device
appliesTo: [incident]
inputs:
  - {name: deviceId, title: Infected device, type: entity_id}
  - {name: reason, title: Reason, type: string}
  - {name: otherDevices, title: Further devices, type: entity_ids, required: false}
configuration:
  schema:
    type: object
    additionalProperties: false
    required: [approvalFromRisk, furtherDevicesLimit]
    properties:
      approvalFromRisk: {enum: [medium, high, critical]}
      furtherDevicesLimit: {type: integer, minimum: 1, maximum: 5}
steps:
  - id: isolate-device
    type: action
    title: Isolate the device
    actionId: endpoint.isolate
    params: {deviceIds: ["{{ inputs.deviceId }}"], comment: "{{ ticket.id }}: contain"}
  - id: further-devices
    type: condition
    title: Further devices affected
    when: {var: inputs.otherDevices, op: not_empty}
    then:
      - id: isolate-further
        type: action
        title: Isolate the further devices
        actionId: endpoint.isolate
        blastRadius: "{{ config.furtherDevicesLimit }}"
        params: {deviceIds: "{{ inputs.otherDevices }}", comment: "{{ ticket.id }}: same"}
```

Actions: `endpoint.isolate` high destructive.

Scenario:

```yaml
suite: sample
cases:
  - id: one-device
    playbookId: isolate-device
    preview: {inputs: {deviceId: "device:laptop-zh-0412"}}
  - id: further-devices
    playbookId: isolate-device
    preview:
      inputs: {deviceId: "device:laptop-zh-0412", otherDevices: ["device:laptop-zh-0413"]}
```

Good:

```yaml
id: isolate-device
version: 1
title: Isolate a device
appliesTo: [incident]
inputs:
  - {name: deviceId, title: Infected device, type: entity_id}
  - {name: otherDevices, title: Further devices, type: entity_ids, required: false}
configuration:
  schema:
    type: object
    additionalProperties: false
    required: [approvalFromRisk, furtherDevicesLimit]
    properties:
      approvalFromRisk: {enum: [medium, high, critical]}
      furtherDevicesLimit: {type: integer, minimum: 1, maximum: 5}
steps:
  - id: isolate-device
    type: action
    title: Isolate the device
    actionId: endpoint.isolate
    params: {deviceIds: ["{{ inputs.deviceId }}"], comment: "{{ ticket.id }}: contain"}
  - id: further-devices
    type: condition
    title: Further devices affected
    when: {var: inputs.otherDevices, op: not_empty}
    then:
      - id: isolate-further
        type: action
        title: Isolate the further devices
        actionId: endpoint.isolate
        blastRadius: "{{ config.furtherDevicesLimit }}"
        params: {deviceIds: "{{ inputs.otherDevices }}", comment: "{{ ticket.id }}: same"}
```

Actions: `endpoint.isolate` high destructive.

Scenario:

```yaml
suite: sample
cases:
  - id: one-device
    playbookId: isolate-device
    preview: {inputs: {deviceId: "device:laptop-zh-0412"}}
  - id: further-devices
    playbookId: isolate-device
    preview:
      inputs: {deviceId: "device:laptop-zh-0412", otherDevices: ["device:laptop-zh-0413"]}
```

## KL-25 A branch that no case of the response suite runs

- Severity: warning
- Applies to: playbook
- Origin: FT-031, AN-073
- Source: FT-031
- Example: [`config/response/tests/shipped-playbooks.yaml`](../config/response/tests/shipped-playbooks.yaml)

**Why.** The response suite is the evidence the promotion takes instead of a shadow evaluation (ADR 0025 S6); a branch it never runs was never previewed.

**What to write instead.** Add a case to the response suite (config/response/tests/*.yaml) whose preview inputs, ticket and values make the condition take that branch.

Bad:

```yaml
id: isolate-device
version: 1
title: Isolate a device
appliesTo: [incident]
inputs:
  - {name: deviceId, title: Infected device, type: entity_id}
  - {name: otherDevices, title: Further devices, type: entity_ids, required: false}
configuration:
  schema:
    type: object
    additionalProperties: false
    required: [approvalFromRisk, furtherDevicesLimit]
    properties:
      approvalFromRisk: {enum: [medium, high, critical]}
      furtherDevicesLimit: {type: integer, minimum: 1, maximum: 5}
steps:
  - id: isolate-device
    type: action
    title: Isolate the device
    actionId: endpoint.isolate
    params: {deviceIds: ["{{ inputs.deviceId }}"], comment: "{{ ticket.id }}: contain"}
  - id: further-devices
    type: condition
    title: Further devices affected
    when: {var: inputs.otherDevices, op: not_empty}
    then:
      - id: isolate-further
        type: action
        title: Isolate the further devices
        actionId: endpoint.isolate
        blastRadius: "{{ config.furtherDevicesLimit }}"
        params: {deviceIds: "{{ inputs.otherDevices }}", comment: "{{ ticket.id }}: same"}
```

Actions: `endpoint.isolate` high destructive.

Scenario:

```yaml
suite: sample
cases:
  - id: one-device
    playbookId: isolate-device
    preview: {inputs: {deviceId: "device:laptop-zh-0412"}}
```

Good:

```yaml
id: isolate-device
version: 1
title: Isolate a device
appliesTo: [incident]
inputs:
  - {name: deviceId, title: Infected device, type: entity_id}
  - {name: otherDevices, title: Further devices, type: entity_ids, required: false}
configuration:
  schema:
    type: object
    additionalProperties: false
    required: [approvalFromRisk, furtherDevicesLimit]
    properties:
      approvalFromRisk: {enum: [medium, high, critical]}
      furtherDevicesLimit: {type: integer, minimum: 1, maximum: 5}
steps:
  - id: isolate-device
    type: action
    title: Isolate the device
    actionId: endpoint.isolate
    params: {deviceIds: ["{{ inputs.deviceId }}"], comment: "{{ ticket.id }}: contain"}
  - id: further-devices
    type: condition
    title: Further devices affected
    when: {var: inputs.otherDevices, op: not_empty}
    then:
      - id: isolate-further
        type: action
        title: Isolate the further devices
        actionId: endpoint.isolate
        blastRadius: "{{ config.furtherDevicesLimit }}"
        params: {deviceIds: "{{ inputs.otherDevices }}", comment: "{{ ticket.id }}: same"}
```

Actions: `endpoint.isolate` high destructive.

Scenario:

```yaml
suite: sample
cases:
  - id: one-device
    playbookId: isolate-device
    preview: {inputs: {deviceId: "device:laptop-zh-0412"}}
  - id: further-devices
    playbookId: isolate-device
    preview:
      inputs: {deviceId: "device:laptop-zh-0412", otherDevices: ["device:laptop-zh-0413"]}
```

## KL-26 A detection rule without a level

- Severity: blocking
- Applies to: notebook, legacy flow, detection rule
- Origin: SM-013, AN-073
- Source: SM-013
- Example: [`flows/simple-detection/rules/vs-builtin-0001-archive-motw-bypass.yaml`](../flows/simple-detection/rules/vs-builtin-0001-archive-motw-bypass.yaml)

**Why.** Without a level the decision flow cannot rank the detection, and a reviewer cannot tell how loud the rule is meant to be.

**What to write instead.** Set level to informational, low, medium, high or critical: the level the detection's signal gets, which routing and the SLA read.

Bad:

```yaml
title: Executable extracted from an archive without Mark-of-the-Web
id: vs-sample-0001
logsource: {product: defender-endpoint, category: device_event}
detection:
  selection: {actionType: FileCreated, zoneIdentifierPropagated: false}
  condition: selection
tags: [attack.defense_evasion, attack.t1553.005]
```

Scenario:

```yaml
name: The archive rule fires on the story
expect:
  decisions:
    - {id: fires, subject: "signal:defender-endpoint:evt-1", ruleIds: [vs-sample-0001]}
```

Good:

```yaml
title: Executable extracted from an archive without Mark-of-the-Web
id: vs-sample-0001
level: high
logsource: {product: defender-endpoint, category: device_event}
detection:
  selection: {actionType: FileCreated, zoneIdentifierPropagated: false}
  condition: selection
tags: [attack.defense_evasion, attack.t1553.005]
```

Scenario:

```yaml
name: The archive rule fires on the story
expect:
  decisions:
    - {id: fires, subject: "signal:defender-endpoint:evt-1", ruleIds: [vs-sample-0001]}
```

## KL-27 A detection rule without an ATT&CK technique tag

- Severity: blocking
- Applies to: notebook, legacy flow, detection rule
- Origin: SM-013, AN-073
- Source: SM-013
- Example: [`flows/simple-detection/rules/vs-builtin-0001-archive-motw-bypass.yaml`](../flows/simple-detection/rules/vs-builtin-0001-archive-motw-bypass.yaml)

**Why.** The ATT&CK coverage of the detection capability and the incident's technique come from the tag; a rule without one is invisible to both.

**What to write instead.** Add the ATT&CK technique the rule detects to tags, as attack.t<nnnn> or attack.t<nnnn>.<nnn> (a tactic tag such as attack.defense_evasion may stay).

Bad:

```yaml
title: Executable extracted from an archive without Mark-of-the-Web
id: vs-sample-0001
level: high
logsource: {product: defender-endpoint, category: device_event}
detection:
  selection: {actionType: FileCreated, zoneIdentifierPropagated: false}
  condition: selection
tags: [attack.defense_evasion]
```

Scenario:

```yaml
name: The archive rule fires on the story
expect:
  decisions:
    - {id: fires, subject: "signal:defender-endpoint:evt-1", ruleIds: [vs-sample-0001]}
```

Good:

```yaml
title: Executable extracted from an archive without Mark-of-the-Web
id: vs-sample-0001
level: high
logsource: {product: defender-endpoint, category: device_event}
detection:
  selection: {actionType: FileCreated, zoneIdentifierPropagated: false}
  condition: selection
tags: [attack.defense_evasion, attack.t1553.005]
```

Scenario:

```yaml
name: The archive rule fires on the story
expect:
  decisions:
    - {id: fires, subject: "signal:defender-endpoint:evt-1", ruleIds: [vs-sample-0001]}
```

## KL-28 A detection rule without a test

- Severity: blocking
- Applies to: notebook, legacy flow, detection rule
- Origin: SM-013, AN-073
- Source: SM-013
- Example: [`flows/simple-detection/scenarios/archive-motw-bypass.yaml`](../flows/simple-detection/scenarios/archive-motw-bypass.yaml)

**Why.** A rule nobody has seen fire on an event may never fire, or fire on everything; the scenario is its evidence for the promotion.

**What to write instead.** Add a scenario beside the rules (scenarios/*.yaml of the flow folder, or capabilities/<capability>/scenarios/<notebook>/) with a decision whose ruleIds names the rule, and a near miss that stays quiet.

Bad:

```yaml
title: Executable extracted from an archive without Mark-of-the-Web
id: vs-sample-0001
level: high
logsource: {product: defender-endpoint, category: device_event}
detection:
  selection: {actionType: FileCreated, zoneIdentifierPropagated: false}
  condition: selection
tags: [attack.defense_evasion, attack.t1553.005]
```

No scenario.

Good:

```yaml
title: Executable extracted from an archive without Mark-of-the-Web
id: vs-sample-0001
level: high
logsource: {product: defender-endpoint, category: device_event}
detection:
  selection: {actionType: FileCreated, zoneIdentifierPropagated: false}
  condition: selection
tags: [attack.defense_evasion, attack.t1553.005]
```

Scenario:

```yaml
name: The archive rule fires on the story
expect:
  decisions:
    - {id: fires, subject: "signal:defender-endpoint:evt-1", ruleIds: [vs-sample-0001]}
```

## KL-29 A bare * wildcard on a whole field

- Severity: warning
- Applies to: notebook, legacy flow, detection rule
- Origin: AN-073
- Source: AN-073
- Example: [`flows/simple-detection/rules/vs-builtin-0001-archive-motw-bypass.yaml`](../flows/simple-detection/rules/vs-builtin-0001-archive-motw-bypass.yaml)

**Why.** A field matched with a bare * looks like a condition in review and filters nothing; it is usually a placeholder that was never filled in.

**What to write instead.** Match the values the rule means (a list, or a modifier such as |endswith), or leave the field out: a bare * matches any value, so it adds no condition.

Bad:

```yaml
title: Executable extracted from an archive without Mark-of-the-Web
id: vs-sample-0001
level: high
logsource: {product: defender-endpoint, category: device_event}
detection:
  selection: {actionType: '*', zoneIdentifierPropagated: false}
  condition: selection
tags: [attack.defense_evasion, attack.t1553.005]
```

Scenario:

```yaml
name: The archive rule fires on the story
expect:
  decisions:
    - {id: fires, subject: "signal:defender-endpoint:evt-1", ruleIds: [vs-sample-0001]}
```

Good:

```yaml
title: Executable extracted from an archive without Mark-of-the-Web
id: vs-sample-0001
level: high
logsource: {product: defender-endpoint, category: device_event}
detection:
  selection: {actionType: FileCreated, zoneIdentifierPropagated: false}
  condition: selection
tags: [attack.defense_evasion, attack.t1553.005]
```

Scenario:

```yaml
name: The archive rule fires on the story
expect:
  decisions:
    - {id: fires, subject: "signal:defender-endpoint:evt-1", ruleIds: [vs-sample-0001]}
```

## KL-30 The rules parameter and rules/*.yaml differ

- Severity: blocking
- Applies to: notebook, legacy flow
- Origin: SM-013 (flow_rules.py --check), AN-073
- Source: SM-013
- Example: [`flows/simple-detection/flow.ipynb`](../flows/simple-detection/flow.ipynb)

**Why.** The files are what a reviewer reads and the parameters cell is what the flow runs (ADR 0011 gives a flow no other file); they must be the same rules.

**What to write instead.** Edit the YAML file, then write the parameters cell from the folder: uv run python -m vibesoar_worker.detection.flow_rules <flow folder> (it also formats the notebook with ruff).

Bad:

`metadata.knots`:

```json
{"name": "Simple detection", "stage": "detect", "sourceId": "defender-endpoint"}
```

Parameters cell:

```python
rules = [
    {
        "title": "Executable extracted from an archive",
        "id": "vs-sample-0001",
        "level": "high",
        "logsource": {"product": "defender-endpoint"},
        "detection": {"selection": {"actionType": "FileCreated"}, "condition": "selection"},
        "tags": ["attack.defense_evasion", "attack.t1553.005"],
    }
]
```

```python
import knots
```

Rule file:

```yaml
{"title": "Executable extracted from an archive", "id": "vs-sample-0001", "level": "low", "logsource": {"product": "defender-endpoint"}, "detection": {"selection": {"actionType": "FileCreated"}, "condition": "selection"}, "tags": ["attack.defense_evasion", "attack.t1553.005"]}
```

Scenario:

```yaml
name: The archive rule fires on the story
expect:
  decisions:
    - {id: fires, subject: "signal:defender-endpoint:evt-1", ruleIds: [vs-sample-0001]}
```

Good:

`metadata.knots`:

```json
{"name": "Simple detection", "stage": "detect", "sourceId": "defender-endpoint"}
```

Parameters cell:

```python
rules = [
    {
        "title": "Executable extracted from an archive",
        "id": "vs-sample-0001",
        "level": "high",
        "logsource": {"product": "defender-endpoint"},
        "detection": {"selection": {"actionType": "FileCreated"}, "condition": "selection"},
        "tags": ["attack.defense_evasion", "attack.t1553.005"],
    }
]
```

```python
import knots
```

Rule file:

```yaml
{"title": "Executable extracted from an archive", "id": "vs-sample-0001", "level": "high", "logsource": {"product": "defender-endpoint"}, "detection": {"selection": {"actionType": "FileCreated"}, "condition": "selection"}, "tags": ["attack.defense_evasion", "attack.t1553.005"]}
```

Scenario:

```yaml
name: The archive rule fires on the story
expect:
  decisions:
    - {id: fires, subject: "signal:defender-endpoint:evt-1", ruleIds: [vs-sample-0001]}
```

## KL-31 The YAML is not plain data

- Severity: blocking, not waivable
- Applies to: playbook, detection rule
- Origin: VS-022 (the playbook loader), AN-073
- Source: VS-022
- Example: [`apps/worker/src/vibesoar_worker/playbooks/library/credential-stealer-response.yaml`](../apps/worker/src/vibesoar_worker/playbooks/library/credential-stealer-response.yaml)

**Why.** The playbook loader refuses anchors (no billion laughs), tags and duplicate keys (YAML would keep the last one silently); the lint says so at the edit.

**What to write instead.** Write the file as plain YAML data of at most 256 KiB in UTF-8: one mapping, no anchors or aliases (write each value out), no tags, every key once.

Bad:

```yaml
id: vs-sample-0001
level: high
level: low
```

Good:

```yaml
title: Executable extracted from an archive without Mark-of-the-Web
id: vs-sample-0001
level: high
logsource: {product: defender-endpoint, category: device_event}
detection:
  selection: {actionType: FileCreated, zoneIdentifierPropagated: false}
  condition: selection
tags: [attack.defense_evasion, attack.t1553.005]
```

Scenario:

```yaml
name: The archive rule fires on the story
expect:
  decisions:
    - {id: fires, subject: "signal:defender-endpoint:evt-1", ruleIds: [vs-sample-0001]}
```

## KL-32 A destructive action without a dry-run preview before it

- Severity: guaranteed by design
- Applies to: playbook
- Origin: AN-073 (guaranteed by design: PlaybookEngine.start)
- Source: AN-073
- Example: [`apps/worker/src/vibesoar_worker/playbooks/library/credential-stealer-response.yaml`](../apps/worker/src/vibesoar_worker/playbooks/library/credential-stealer-response.yaml)
- Proven by: [`apps/worker/tests/playbooks/test_lint.py`](../apps/worker/tests/playbooks/test_lint.py)

**Why.** NFR-16 asks for a dry-run preview before a destructive action. A playbook has no way to skip it: the preview is the dry run of the whole playbook, and PlaybookEngine.start raises PlaybookNotReadyError without writing anything when it is not ready. The wrong choice is designed away, so there is no check.

**What to write instead.** Nothing to write: the playbook engine previews the whole run (every step's action, targets, blast radius and approvals) and engine.start refuses a run whose preview is not ready, before any step is requested.

## KL-33 A comment that is not a workaround or an external dependency

- Severity: warning
- Applies to: notebook, legacy flow, action script, playbook, detection rule
- Origin: AN-082 (the user's decision 2 of 2026-11-23); the allowed forms are VL-1's (AN-075), knots.lint.comments
- Source: AN-082
- Example: [`capabilities/detection/silver/silver-taxii-cti.ipynb`](../capabilities/detection/silver/silver-taxii-cti.ipynb)
- Example (action script): [`scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py`](../scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py)

**Why.** The code has to be clear on its own, for the model and for the four-eyes review of a promotion: a comment goes stale while the code it explains changes, and an ad-hoc note is a promise nobody tracks. The exceptions are what the code cannot say: a workaround with its reference and end, and what an external system requires. Read with tokenize (a # in a string is not a comment); markdown cells and docstrings are documentation and are not read; a shebang and an encoding line pass on lines 1 and 2 of a script. A # noqa: <CODE> <reason> line counts as a suppression, not as a comment; whether a noqa silences a finding is KL-20's business, and KL-20 says to rewrite the line instead. A warning, never blocking: a comment is not a security finding, and a bank's own rule cannot raise it (a bank rule only adds BL-<n> findings).

**What to write instead.** Say it in the code instead: name what the comment explains (extract a function, or give the value a named variable), and put the explanation of a notebook in its markdown cell, of a script in its docstring, of a playbook in its description and step titles. A comment stays only for a workaround, # WORKAROUND(<issue id or link>): <what and until when>, or an external dependency, # EXTERNAL(<system>): <what it requires>; in Python a suppression names its code and a reason, # noqa: <CODE> <reason>. A TODO, FIXME, HACK or XXX, a 'for now' or a 'temporary' is a ticket, not a comment.

Bad:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    # TODO: drop the informational ones for now
    knots.emit("silver.signals", alert)
```

Good:

File `silver-defender-xdr.ipynb`, `metadata.knots`:

```json
{"kind": "silver", "capability": "detection", "source": "defender-xdr", "inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}
```

```python
import knots

for alert in knots.read("bronze.defender-xdr"):
    # EXTERNAL(Defender XDR): an alert names its entities in evidence
    knots.emit("silver.signals", alert)
```

## VL-1 A comment in the repository's code

- Severity: blocking
- Applies to: repository code: Python, TypeScript, JavaScript
- Origin: AN-075, the user's decision 2 of 2026-11-23 (Wave A8); docstrings allowed by the user's decision of 2026-11-25 (AN-086)
- Source: AN-075
- Example: [`packages/lint/src/vibesoar_lint/tools.py`](../packages/lint/src/vibesoar_lint/tools.py)

**Why.** The code must be clear enough on its own, for the model and for people. A comment repeats what a name could say, goes stale when the code changes and is still read as true. Only two facts cannot live in a name: a workaround (until when, and why) and what an external dependency requires. The why of a module, class or function (an NFR or ADR reference, the security reasoning) goes in its docstring, or in TypeScript in a `/** */` doc block directly before the declaration; neither counts. A string statement or a `/** */` that documents nothing is a comment. `packages/lint/baseline/comments.json` holds the comments that existed when the rule came; a file never goes above its count, and a new file starts at zero.

**What to write instead.** Say it in the code: a name that says what the comment said (rename the variable, function or class), a function extracted and named for what the block does, or a named constant for the value. Only two comments stay: `# WORKAROUND(<issue id or upstream link>): <what and until when>` and `# EXTERNAL(<system>): <what the external dependency requires>`; a tool pragma names its reason (`# noqa: S603 <reason>`). The why (an NFR or ADR reference, the security reasoning) goes in the docstring of the module, class or function.

Bad:

Python:

```python
def expire(sessions: list[Session]) -> list[Session]:
    # 900 seconds is the 15 minute idle limit
    kept = [s for s in sessions if s.idle_seconds < 900]  # TODO: from the config
    "the audit trail needs the expired ones too"
    return kept
```

TypeScript:

```ts
export async function load(id: string): Promise<Ticket> {
  /** the proxy drops the first request */
  // so try three times
  return fetchWithRetry(`/api/tickets/${id}`, 3);
}
```

Good:

Python:

```python
IDLE_LIMIT_SECONDS: Final = 15 * 60
"""NFR-03: a session ends after 15 minutes without a request."""


def without_idle_sessions(sessions: list[Session]) -> list[Session]:
    """Expired sessions are dropped before any read: deny by default (NFR-04)."""
    return [session for session in sessions if session.idle_seconds < IDLE_LIMIT_SECONDS]


def policy_key(policy: FirewallPolicy) -> str:
    # EXTERNAL(FortiGate): a policy id is unique only inside its VDOM, so the key names both
    return f"{policy.vdom}/{policy.policy_id}"
```

TypeScript:

```ts
// WORKAROUND(AN-075): the demo proxy drops a first request until its image 2.4 lands
const ATTEMPTS_THROUGH_THE_DEMO_PROXY = 3;

/** Reads one ticket; the API masks CID fields without need to know (NFR-07). */
export async function ticketById(id: string): Promise<Ticket> {
  return fetchWithRetry(`/api/tickets/${id}`, ATTEMPTS_THROUGH_THE_DEMO_PROXY);
}
```

## VL-2 A UI string outside the i18n catalog

- Severity: blocking
- Applies to: apps/web/src, except tests (`*.test.ts(x)`, `test/`) and the MSW dev handlers
- Origin: AN-076, the prose rules of CLAUDE.md become checks (Wave A8)
- Source: AN-076
- Example: [`apps/web/src/findings/FindingPanel.tsx`](../apps/web/src/findings/FindingPanel.tsx)

**Why.** CLAUDE.md: new UI strings go through the i18n catalog (NFR-14: English in the demo, the catalog ready for German, French and Italian). The rule reads JSX text, a string rendered as a child, and the attributes people read: `title`, `placeholder`, `alt` and the ARIA attributes that hold text (`aria-label`, `aria-description`, `aria-roledescription`, `aria-placeholder`, `aria-valuetext`, `aria-braillelabel`, `aria-brailleroledescription`). ARIA attributes that hold a token or an id (`aria-hidden`, `aria-live`, `aria-labelledby`, ...) and every other attribute (`className`, `role`, `data-*`) are not text, and a string without a letter (`·`, `/`) needs no translation. Tests and the MSW dev handlers are left out by the ESLint configuration (`eslint.config.js`), never by a suppression on a line.

**What to write instead.** Put the text in the i18n catalog (apps/web/src/i18n/catalog/en.ts) under a key of your area and render it with `const t = useT();` and `{t("<area>.<key>")}`, also in `aria-label={t("…")}`, `title`, `placeholder` and `alt`; values go in as parameters, `t("<key>", { count })`.

Bad:

TypeScript:

```tsx
export function SaveButton() {
  return <button title="Save the ticket">Save</button>;
}
```

Good:

TypeScript:

```tsx
export function SaveButton() {
  const t = useT();
  return (
    <button title={t("ticket.save.hint")}>
      <span aria-hidden="true">·</span> {t("ticket.save")}
    </button>
  );
}
```

## VL-3 An absolute URL in the web app

- Severity: blocking
- Applies to: apps/web/src, except tests (`*.test.ts(x)`, `test/`) and the MSW dev handlers
- Origin: AN-076, the prose rules of CLAUDE.md become checks (Wave A8)
- Source: AN-076
- Example: [`apps/web/src/shell/auth.ts`](../apps/web/src/shell/auth.ts)

**Why.** NFR-01: KNOTS runs self-hosted and air-gapped, with no runtime call to a SaaS or a CDN, fonts and assets bundled. The rule refuses every string or template part with an absolute `http(s)://` or `ws(s)://` URL with a host, or a protocol-relative `//host`, anywhere in the web app's code: in `fetch`, `src` and `href`, and also in `new URL`, a `WebSocket` or a dynamic import. The allowed places are outside its files: the Vite configuration (`apps/web/vite.config.ts`), the tests that build fake origins (`*.test.ts(x)`, `test/`) and the MSW mock world (`devHandlers.ts`).

**What to write instead.** Call the API through @vibesoar/contracts-ts and serve every asset from the app's own origin (bundled by Vite, a relative path such as `/assets/…`); a URL of another system is configuration of a connector on the server, never a literal in the web app.

Bad:

TypeScript:

```ts
export const FONT = "https://fonts.example/inter.woff2";
export const loadScript = () => import("https://cdn.example/widget.js");
```

Good:

TypeScript:

```ts
export const LOGO = "/assets/logo.svg";
export const loginUrl = (returnTo: string) => `/login?returnTo=${encodeURIComponent(returnTo)}`;
```

## VL-4 An absolute URL in the API or the worker

- Severity: blocking
- Applies to: apps/api/src and apps/worker/src
- Origin: AN-076, the prose rules of CLAUDE.md become checks (Wave A8)
- Source: AN-076
- Example: [`apps/api/src/vibesoar_api/auth/settings.py`](../apps/api/src/vibesoar_api/auth/settings.py)

**Why.** NFR-01 and NFR-02: nothing leaves without an explicit, configured connector. A string constant (not a docstring) with an absolute `http(s)://` or `ws(s)://` URL and a literal host is refused; an f-string whose host comes from configuration (`f"https://{settings.host}/..."`) passes. The allowed places: the connector SDK (`packages/connector-sdk/`) and the mock world (`packages/connectors-mock/`, `scripts/demo_connectors/`) lie outside the rule's folders, and so do the tests that build fake origins; inside them, `apps/api/src/vibesoar_api/auth/settings.py` (configuration: the local defaults of the OIDC settings, overridden by the environment); `apps/worker/src/vibesoar_worker/connectors/replay.py` (the mock world: the in-process replay world's base URL, never resolved); `apps/worker/src/vibesoar_worker/connectors/scenarios.py` (the mock world: the demo mock world's default address on the loopback interface).

**What to write instead.** Read the address from configuration: a field of the module's settings (`apps/api/src/vibesoar_api/auth/settings.py`) or a connector's configuration, which the connector SDK resolves; never a literal host in the code.

Bad:

Python:

```python
SOC_PORTAL: Final = "https://portal.soc.example/api"


async def push(client: httpx.AsyncClient, feed: str) -> httpx.Response:
    return await client.post(f"https://intel.example/feeds/{feed}")
```

Good:

Python:

```python
class IntelSettings(BaseSettings):
    portal_url: AnyHttpUrl


async def push(client: httpx.AsyncClient, settings: IntelSettings, feed: str) -> httpx.Response:
    return await client.post(f"{settings.portal_url}/feeds/{feed}")
```

## VL-5 An import across an architecture boundary

- Severity: blocking
- Applies to: apps/, packages/connectors-mock, the lint engine of knots-sdk
- Origin: AN-076, the prose rules of CLAUDE.md become checks (Wave A8)
- Source: AN-076
- Example: [`apps/api/src/vibesoar_api/tickets/listing.py`](../apps/api/src/vibesoar_api/tickets/listing.py)

**Why.** The architecture's boundaries, each with its origin: the API never imports the sandbox, a kernel, the notebook harness or the worker, and never starts a process (ADR 0018 K4, ND6); only the kernel package's entry point and the notebook connector import the kernel host (NB-021); apps read the policy through `active_policy()`, never a rule table, and source modules never import `BASELINE` (CF-012, before a grep in `make lint-bans`); the mock connectors import no network library (NFR-01, NFR-02); the lint engine does no I/O and imports the standard library and the SDK only (AN-070, AN-073). Each boundary names files it expects, so a moved folder fails the rule instead of passing it empty. The rule replaces the AST tests that checked the same imports.

**What to write instead.** Keep to the boundary the message names: the API hands work to the worker through the durable queue (a Procrastinate job) and never starts a process or a kernel; only the kernel package starts a kernel host; apps read policy through `vibesoar_policy.active_policy()`, never a rule table or `BASELINE`; the mock connectors answer in process, without a network library; the lint engine stays pure (no I/O, the standard library and the SDK only).

Bad:

Python: in apps/api/src

```python
import subprocess

from vibesoar_policy.engine import RULES
from vibesoar_worker.kernels import runtime
```

Good:

Python: in apps/api/src

```python
from vibesoar_policy import active_policy

from vibesoar_api.kernel.queue import defer_with_procrastinate


def rules_now() -> object:
    return active_policy().rules
```

## VL-6 The web app talks to the API around contracts-ts

- Severity: blocking
- Applies to: apps/web/src, except tests (`*.test.ts(x)`, `test/`) and the MSW dev handlers
- Origin: AN-076, the prose rules of CLAUDE.md become checks (Wave A8)
- Source: AN-076
- Example: [`apps/web/src/activity/attachments.ts`](../apps/web/src/activity/attachments.ts)

**Why.** The contract in packages/contracts is the source of truth; the web app validates every answer with the generated zod schemas. The rule refuses a direct `fetch`, `XMLHttpRequest`, `EventSource`, `WebSocket` or `sendBeacon`, an HTTP library, a deep import into contracts-ts, and an `/api/` path written by hand. The browser navigations of the OIDC login, which are not contract routes, are the only allowed paths, by exact literal: `apps/web/src/shell/auth.ts`: `/api/v1/auth/login`, `/api/v1/auth/`, `/api/v1/auth/step-up`; `apps/web/src/shell/signOut.ts`: `/api/v1/auth/logout`.

**What to write instead.** Call the generated client of @vibesoar/contracts-ts (its hooks and functions, and `get<Operation>Url(...)` for a link), imported from the package root; a new endpoint goes into packages/contracts first and is generated.

Bad:

TypeScript:

```ts
export const ticket = (id: string) =>
  fetch(`/api/v1/tickets/${id}`).then((answer) => answer.json());
```

Good:

TypeScript:

```ts
import { getGetAttachmentUrl, getTicket } from "@vibesoar/contracts-ts";

export const ticket = (id: string) => getTicket(id);
export const download = (ticketId: string, attachmentId: string) =>
  getGetAttachmentUrl(encodeURIComponent(ticketId), encodeURIComponent(attachmentId));
```

## VL-7 A contract model without camelCase JSON

- Severity: blocking
- Applies to: packages/contracts/src
- Origin: AN-076, the prose rules of CLAUDE.md become checks (Wave A8)
- Source: AN-076
- Example: [`packages/contracts/src/vibesoar_contracts/base.py`](../packages/contracts/src/vibesoar_contracts/base.py)

**Why.** CLAUDE.md: JSON fields are camelCase, Python attributes snake_case. Every Pydantic model of the contracts reaches an `alias_generator=to_camel` through its bases, no base switches it off, and every explicit alias is a camelCase literal. One external wire format is exempt: `vibesoar_contracts.cti.TaxiiModel` (TAXII 2.1 objects keep the snake_case names of the standard; they are read from a TAXII server and are never an API body). The exemption is itself checked: it holds only while no route of `vibesoar_contracts.routes` names such a model and no camelCase model nests one.

**What to write instead.** Derive the model from `vibesoar_contracts.base.ContractModel`, which sets `alias_generator=to_camel`; a field whose generated name is wrong takes an explicit camelCase alias, `Field(alias="hits90d")`; never switch the generator off.

Bad:

Python: in packages/contracts/src

```python
class Sighting(BaseModel):
    first_seen: AwareDatetime


class RuleHits(ContractModel):
    hits_90d: int = Field(alias="hits_90d")
```

Good:

Python: in packages/contracts/src

```python
class Sighting(ContractModel):
    first_seen: AwareDatetime
    hits_90d: int = Field(alias="hits90d")
```

## VL-8 A changing route that writes no audit record and no activity entry

- Severity: blocking
- Applies to: the contract routes (packages/contracts) and their handlers in apps/api/src
- Origin: AN-076, the prose rules of CLAUDE.md become checks (Wave A8)
- Source: AN-076
- Example: [`apps/api/src/vibesoar_api/kernel/events.py`](../apps/api/src/vibesoar_api/kernel/events.py)

**Why.** CLAUDE.md: every mutating endpoint writes one audit record and one activity entry; both come from the domain event in the outbox. For every route of `vibesoar_contracts.routes` that is not a GET, the rule finds its handler (the decorator that names the operation id) and follows the calls through the API and the packages to a construction of `OutboxEvent`. AN-066's sweep proves at run time that the route commits before it answers; this check proves the event is there. The routes that change nothing are listed with their reason: `previewMarkdown` (renders and sanitizes a comment draft; it stores nothing); `previewFirewallChange` (a dry run of a firewall change: the policy impact, stored nowhere); `previewSighting` (shows the sighting that a publish would send, without sending it); `previewSuppression` (counts the signals a suppression would match, without creating it). The list cannot hide a change: a listed route that reaches an `OutboxEvent` or a database write the AST can see (`session.add`, `add_all`, `merge`, `delete`, a SQLAlchemy `insert`, `update` or `delete`, an `INSERT`, `UPDATE` or `DELETE` in `text()`) is refused, and so is a listed name that is no changing route.

**What to write instead.** Emit the domain event in the same transaction as the change: `vibesoar_api.kernel.events.emit(session, event_type=..., aggregate_type=..., aggregate_id=..., actor_id=...)`; the outbox consumer writes the one audit record and the one activity entry. A route that changes nothing (a preview) uses POST only for its body, and is listed in `READ_ONLY_ROUTES` with its reason.

Bad:

Python: in apps/api/src

```python
@contract_route(router, "closeWidget")
async def close_widget(session: SessionDep, widget_id: str) -> Widget:
    row = await load_widget(session, widget_id)
    row.state = "closed"
    return to_contract(row)
```

Good:

Python: in apps/api/src

```python
@contract_route(router, "closeWidget")
async def close_widget(session: SessionDep, principal: PrincipalDep, widget_id: str) -> Widget:
    row = await load_widget(session, widget_id)
    row.state = "closed"
    emit(
        session,
        event_type="widget.closed",
        aggregate_type="widget",
        aggregate_id=widget_id,
        actor_id=principal.user_id,
    )
    return to_contract(row)
```

## VL-9 Generated code edited by hand

- Severity: blocking
- Applies to: packages/contracts-ts/src/generated, packages/contracts/openapi.json
- Origin: AN-076, the prose rules of CLAUDE.md become checks (Wave A8)
- Source: AN-076
- Example: [`packages/contracts-ts/src/generated.test.ts`](../packages/contracts-ts/src/generated.test.ts)

**Why.** CLAUDE.md: the TypeScript client, zod schemas and MSW mocks are generated from the contract by orval and never edited by hand. The rule is the existing tests: `packages/contracts-ts/src/generated.test.ts` and `packages/contracts/tests/test_openapi.py` regenerate into a scratch folder and fail when the committed files differ (`make test`, part of `make check`).

**What to write instead.** Change the Pydantic models or routes in packages/contracts, then run `pnpm --filter @vibesoar/contracts-ts generate`, which exports openapi.json and the fixtures and regenerates src/generated with orval and prettier; commit what it writes.

Bad:

TypeScript: a hand edit in src/generated/client/index.ts

```ts
export const getTicketUrl = (ticketId: string) => {
  return `/api/v1/tickets/${ticketId}?debug=1`;
};
```

Good:

Shell:

```sh
pnpm --filter @vibesoar/contracts-ts generate
```

## VL-10 SQL built from strings, TLS verification off, or HTML outside the sanitizer

- Severity: blocking
- Applies to: Python and TypeScript outside tests (`tests/`, `test/`, `*.test.ts(x)`), as Semgrep scans
- Origin: AN-076, the prose rules of CLAUDE.md become checks (Wave A8)
- Source: AN-076
- Example: [`packages/layers/src/vibesoar_layers/calls.py`](../packages/layers/src/vibesoar_layers/calls.py)

**Why.** The three project rules of Semgrep (`semgrep.yml`), run offline in `make check` with no tool beyond the repository, while CI keeps running Semgrep with the same three rules and the registry packs: `vibesoar-inner-html-outside-the-sanitizing-component` (ESLint knots/vl-10-sanitized-html); `vibesoar-sql-text-built-from-strings` (vs-repo-lint, sql_findings); `vibesoar-tls-verification-disabled` (vs-repo-lint, tls_findings). A test keeps the list equal to the rule ids of `semgrep.yml`. An f-string or `+` made only of literals and module constants (`APP_ROLE`, `_COLUMNS`) is constant SQL and passes; any other value in SQL text is refused. The migrations are left out, as in Semgrep, because they interpolate only module constants.

**What to write instead.** SQL takes bound parameters (`text("... :name")` with a parameter dict), `psycopg.sql.Identifier` and `sql.Literal` for names, or SQLAlchemy constructs, never a string built with an f-string, `%`, `.format()` or `+`; TLS verification stays on for every connector and IdP call (NFR-09); HTML is assigned only in `apps/web/src/activity/MarkdownHtml.tsx` (NFR-11). The rules are the Semgrep rules of `apps/api/src/vibesoar_api/security/scanners/semgrep.yml`, which CI runs too.

Bad:

Python:

```python
async def ticket(session: AsyncSession, ticket_id: str) -> Row:
    found = await session.execute(text(f"SELECT * FROM tickets WHERE id = '{ticket_id}'"))
    return found.one()


def directory() -> httpx.AsyncClient:
    return httpx.AsyncClient(verify=False)
```

TypeScript:

```ts
export function show(element: HTMLElement, html: string): void {
  element.innerHTML = html;
}
```

Good:

Python:

```python
async def ticket(session: AsyncSession, ticket_id: str) -> Row:
    found = await session.execute(text("SELECT * FROM tickets WHERE id = :id"), {"id": ticket_id})
    return found.one()


def directory(settings: DirectorySettings) -> httpx.AsyncClient:
    return httpx.AsyncClient(verify=settings.ca_bundle)
```

TypeScript:

```tsx
export function Comment({ html }: { html: string }) {
  return <MarkdownHtml html={html} />;
}
```

## VL-11 A private value of the owner's site in the repository

- Severity: blocking
- Applies to: every file git would publish (tracked, and untracked but not ignored): its content, its path and a symlink's target
- Origin: OS-003, wave OS: KNOTS is published as open source (the owner's decision of 2026-11-28)
- Source: OS-003
- Example: [`infra/site/site.env.example`](../infra/site/site.env.example)

**Why.** KNOTS is published with a fresh history, so the tracked tree must hold nothing of the owner's own installation: IP addresses, host names, the domain, user names, real names, email addresses, the proxy. The values come from two untracked, git-ignored files of `infra/site/` (mode 0600): every value of `site.env` (OS-002, read through `scripts/homelab/site_file.py`; a list key such as `KNOTS_SITE_LOCAL_USERS` split at its commas, and every address inside `KNOTS_SITE_LAN_RANGE`; the keys the owner names in `KNOTS_SITE_PUBLIC_KEYS` hold values made public on purpose and are skipped, the same skip as OS-002's check) and every line of `private-words.txt`, the deny list of names, emails and words the owner never wants published. A value matches as a whole word, ignoring case; a letter, digit or `_` beside it makes it part of another word. A value the owner left equal to the example's documentation placeholder (a documentation address, a `.example` name) is public and skipped. The finding names the file, the line and the key or the deny list's line, never the value. Without a site file the deny list alone is used; with neither the rule says so and passes, because a stranger's checkout holds nothing private. OS-006's export runs it on the exported tree: `vs-repo-lint --root <export> --site-dir <checkout>/infra/site private`.

**What to write instead.** Name the value by its role ("the test host's address", "the owner") or write the example's placeholder (a documentation address such as 192.0.2.10, a `.example` name); a script reads the real value from the site file (`python3 -I scripts/homelab/site_file.py get <KEY>`). Never quote the value, not even as a do-not-use example.

Bad:

Markdown:

```markdown
Deploy: `git push deploy@198.51.100.23:knots.git main`, then
`ssh deploy@198.51.100.23` and open https://soc-test.lab.example through 198.51.100.40.
Questions to Rosalind Quentin.
```

Good:

Markdown:

```markdown
Deploy: push main to the test host's bare repository
(`KNOTS_SITE_TEST_REMOTE` in `infra/site/site.env`), then ssh to the test host
(`KNOTS_SITE_REMOTE_USER` at `KNOTS_SITE_TEST_ADDRESS`) and open its public name through
the proxy (`KNOTS_SITE_PROXY`).
Questions to the owner.
```

# KNOTS Simple Vulnerability Prioritisation

The decision flow behind the **priority and remediation SLA of a vulnerability** (stage
`assess`, decision point `vulnerability_priority`, capability ticketing,
[ADR 0016](../../docs/adr/0016-knots-simple-capabilities-and-decision-flows.md)). KNOTS
asks it about every vulnerability work item (`SEC-VUL-…`) once the item is linked to its
affected hosts, and shows the result on the work item: "Assessment pending", then
"Prioritised by KNOTS Simple Vulnerability Prioritisation, flow simple-vuln-priority v<n>"
with the factors.

The flow **proposes**; KNOTS applies under its own rules. A higher priority or an earlier
due date is applied at once. A **lower priority or a later due date is never applied
without a person**: it stays a proposal on the work item ("proposes priority low, not
applied: only a person lowers a priority"), and the assignee decides.

## What it decides

For each affected host, from the parameters:

1. **CVSS** gives the base priority (`cvss_bands`: 9.0 critical, 7.0 high, 4.0 medium,
   else low).
2. **Known exploited** (on the KEV list) raises it by `known_exploited_raise` (1).
3. **Internet exposure** raises it by `internet_facing_raise` (1). A host is
   internet-facing when its NAC zone starts with one of `internet_facing_zone_prefixes`
   (`zone:dmz-`).
4. **Service criticality** adjusts it (`criticality_adjustment`: tier 2 and tier 3 one
   lower).
5. **Environment** caps it (`environment_ceiling`: TEST at most medium, DEV at most low).
6. The **SLA** is `sla_days_by_priority` for that priority (critical 7, high 14, medium 30,
   low 90 days), but never later than the bank's SLA table by environment and criticality
   (`sla_days_ceiling`, the table of `vibesoar_policy.sla`).

The strictest host decides: the highest priority and the shortest SLA. The record:
the risk class is the priority, the finding `sla` carries `priority` and `slaDays`, and the
findings `cvss`, `known_exploited`, `internet_exposure`, `environment` and
`service_criticality` explain it. A host the inventory does not know is left out
(`host_not_in_inventory`, verdict `review`).

**Input** (built by KNOTS, `context`): `cves`, `cvss` (the highest CVSS of the scanner's
findings for the work item's CVEs on its hosts), `knownExploited`, `exploitAvailable`,
`priority` (as set now) and `hosts` (`deviceId`, `environment`, `criticality`, `zoneId`).
**Lookup:** `knots.lookup_hosts` for the environment and criticality from the synced
inventory; where the flow may not see a host (its classification cap), the context's
values count.

**A vulnerability from an advisory** gets the same decision (GAPS G4): KNOTS asks about it
with the hosts the advisory matched in the inventory, or with `"hosts": []` when none is
known yet (`apps/worker/src/vibesoar_worker/vulnerability_priority/README.md`, "the
request sweep"). Without a host the flow declines, and the KNOTS default proposes the
remediation SLA of the item's severity (critical 7, high 14, medium 30, low 90 days) with
the finding `no_affected_host`: the note says "no affected host known".

**Without a CVSS** the flow declines the item (`knots.skip`) and **the KNOTS default**
decides (`apps/worker/src/vibesoar_worker/vulnerability/decision_spec.py`): today's rule of
`vibesoar_policy.sla`, the SLA by environment and criticality of the strictest host (PROD
tier 0 in 7 days, DEV in 90 days), with the priority as it was set. The default also
decides without a promoted flow and when a run fails; the work item then says "the KNOTS
default".

The demo's outcomes are the same with the flow and with the default: `SEC-VUL-48260`
(E-Banking Portal PROD, tier 0, internet-facing) is due 7 days after it was raised and
stays critical; `SEC-VUL-48261` (the same CVE on DEV) is due 90 days after it was raised;
the flow proposes low there, and the person's medium stays
(`apps/worker/tests/vulnerability_priority/test_units.py`).

## How to change it

1. Change the **parameters cell**. For example, a bank that wants known exploited CVEs on
   TEST handled like PROD sets `environment_ceiling["TEST"] = "critical"` and
   `sla_days_ceiling["TEST"]` to the PROD row; one that treats its partner extranet as
   internet-facing adds `"zone:extranet-"` to `internet_facing_zone_prefixes`.
2. Or change the logic in the cells below it. Finding kinds and message keys must stay in
   the capability's catalog (`vulnerability.priority.<kind>`); a record outside it is
   rejected and the KNOTS default decides. A flow writes no free text.
3. Prove the change: `make flow-test NAME=simple-vuln-priority` (100 % coverage) and the
   scenarios in `scenarios/` (`make flows-scenarios`). Add a scenario for what you
   changed; at least two scenarios must expect different outcomes.
4. Commit, deploy to TEST, run the scenarios and a shadow run in KNOTS (`/admin/flows`);
   another platform admin promotes it. The canary `flow-simple-vuln-priority` (a known
   exploited CVE on a synthetic internet-facing tier-0 PROD host must be critical) then
   checks PROD every 15 minutes.

## Scenarios

| Scenario | Story | Expected |
|---|---|---|
| `kev-on-internet-facing-ebanking-prod-is-critical` | SEC-VUL-48260: CVE-2026-27481 (CVSS 9.1, KEV) on EBK-ZH-WEB01/02 and EBK-GE-WEB01 in the e-banking DMZ | `acceptable`, critical, 7 days |
| `same-cve-on-dev-is-low` | SEC-VUL-48261: the same CVE on EBK-ZH-D-APP01 (DEV) | `acceptable`, low, 90 days |
| `missing-cvss-falls-back-to-the-knots-default` | A finding without a CVSS on a tier-0 PROD server | `fallback` (the KNOTS default), the priority as set, 7 days, `cvss_missing` |
| `advisory-with-known-hosts-is-prioritised-like-a-scanner-finding` | SEC-VUL-48254 from the BACS advisory SEC-ADV-48251: CVE-2026-31940 (CVSS 9.8, KEV) on the internet-facing VPN appliances (PROD, tier 1) the advisory matched | `decided`, `acceptable`, critical, 7 days |
| `advisory-without-a-known-host-takes-the-sla-of-its-severity` | An advisory's vulnerability before any affected host is known, no CVSS | `fallback` (the KNOTS default), `review`, the priority as set (high), 14 days, `no_affected_host` |

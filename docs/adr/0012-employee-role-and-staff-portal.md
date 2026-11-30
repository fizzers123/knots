# ADR 0012: The `employee` role and the staff portal

- Status: accepted
- Date: 2026-10-30
- Decided in: `docs/history/knots/KNOTS_BACKLOG.md`, decision D4
- Implemented in: KN-002 (portal contracts, comment visibility), KN-003 (role, policy, realm users), KN-015 (portal API), KN-024 (portal UI), KN-033 (threat model)

## Context

Until now only security staff used the product. Requests and reports from the rest of the bank arrived by mail, phone or another tool and were typed in by hand. KNOTS adds a staff portal where every employee can report a security issue ("I think I clicked a phishing link"), request access and request a firewall rule, and then follow what happens.

This makes the whole workforce, several thousand people, into users. Some of their accounts will be compromised, some people will make mistakes, and a few may act against the bank. Free text from thousands of people is also where client identifying data (CID) ends up by accident. Whatever the portal allows must be safe for all of them.

## Decision

- **One sign-in for everybody.** Every employee signs in through the same Keycloak realm with MFA, enforced through the `acr` claim (NFR-03). The session limits are the same as for everyone else: 15 minutes idle, 8 hours absolute. In production the role comes from a directory group that contains all staff. In the demo it comes from fictional realm users, such as `jmeier` (Finance, the demo victim) and `tmeyer` (a new joiner).
- **A new role `employee`, portal only.** Deny by default (NFR-04). The role may:
  - create the portal items: security report, access request and firewall request
  - read the work items the person raised or is named in (requester, the person access is requested for, watcher, or the approver of a step assigned to them), in the requester view only
  - decide an approval step assigned to them, for example as line manager or service owner, under the usual four-eyes rules (NFR-05)

  The classification cap and CID masking apply unchanged. Involvement lets a person read an item; it never lifts the cap. A work item the person may not read answers 404, not 403, so its existence is not revealed.

- **Staff with other roles keep them.** An analyst also has `employee` and sees the portal next to their work views.
- **Fixed fields, one free-text field.** Every portal field is chosen from a catalog: report categories, "what was affected" choices, entitlements from the inventory and directory, firewall objects from the inventory and zones, services from a port and protocol list, environments. The **justification** (and for a security report, the **description**, at most 2000 characters) is the only free text. It is sanitized as markdown on the server and the client (NFR-11). Requests with extra fields or free text elsewhere are rejected with 422.
- **The employee does not route.** Priority, team, classification and assignee are set by routing rules, never by the requester. Security reports go to SOC L1, firewall requests to Network Security, and access requests to the line manager and then the service owner.
- **SoD check on access requests.** A request that would create a segregation of duties conflict (for example payment entry plus payment release) names the conflicting entitlements to the requester and flags them to the approver.
- **Requester view.** A requester sees the fields of their own work item, the comments marked with the visibility `requester`, and the state changes in plain language. Internal notes, entities, enrichment, signals and other teams' work stay hidden. Comments are `internal` by default, so an analyst has to choose to write to the requester. A requester can reply, and the reply has the visibility `requester`.
- **Limits.** Rate limits per user on every portal mutation, and CSRF protection as for every cookie session (NFR-11). Each portal mutation writes one audit record and one activity entry. Notifications to requesters carry no content, only a link (NFR-07).

## Consequences

- Reports and requests arrive structured and routed, with an audit trail from the first click. Triage is faster because nothing needs retyping.
- A compromised employee account can create items and read only that person's own items, and it cannot choose where they go or how urgent they are. Rate limits stop flooding. KN-033 threat-models the portal as used by the whole organisation.
- Fixed fields limit what people can say. Reports that do not fit a category go under "Other", with the description as the only detail. This trade-off is intended: less free text means less CID in the wrong place and less room for injection.
- Comment visibility becomes part of every activity read. KN-024 tests that no internal note ever reaches the requester view.

## Alternatives considered

- **A separate portal application or a separate realm.** It would isolate the workforce from the security tools, but it means two identities, two MFA setups and a second app to secure. One realm with a deny-by-default role gives the same separation in the policy, where it is tested.
- **The bank's ITSM portal** (for example a ServiceNow catalog) as the front door, with a connector into KNOTS. Many banks will want this, and it stays possible later. For the demo, and for banks without such a portal, KNOTS needs its own.
- **Free-text forms.** Rejected: they invite CID, make routing guesswork and give an attacker the largest input to work with.
- **Reporting by mail only.** The "Report phishing" mailbox stays as a source of signals (KN-013), but it gives the reporter no way to follow up, and it cannot carry access or firewall requests.
- **Anonymous reports.** Rejected for the portal: every item needs an authenticated requester for follow-up and accountability. Anonymous whistleblowing belongs in the bank's dedicated channel, not in a security tool.

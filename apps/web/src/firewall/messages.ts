import type { FeatureMessages } from "../i18n";

/**
 * Strings of KNOTS Simple Firewall Rule Management (SM-011): the risk assessment of a
 * firewall change and the recertification selection of a rule. The finding texts are the
 * capability's catalog (`firewall.change.*`, `firewall.recert.*`): a decision flow names a
 * key and its fields, never a text of its own.
 *
 * FT-010 adds proposing a change from a rule or a ticket, its preview, and the workflow
 * (`firewall.propose.*`, `firewall.preview.*`, `firewall.path.*`, `firewall.request.*`,
 * `firewall.workflow.*`).
 */
export const messages = {
  en: {
    "firewall.decision.title.change": "Risk assessment",
    "firewall.decision.title.recertification": "Recertification selection",
    "firewall.decision.loading": "Loading the risk assessment…",
    "firewall.decision.error": "The risk assessment could not be loaded.",
    "firewall.decision.pending": "Assessment pending",
    "firewall.decision.pendingHint.change":
      "KNOTS Simple Firewall Rule Management is assessing the change, usually within a few seconds. Until then it counts as high risk.",
    "firewall.decision.pendingHint.recertification":
      "KNOTS Simple Firewall Rule Management is assessing whether the rule is due for a review.",
    "firewall.decision.failed": "Not assessed. Until it is, the change counts as high risk.",
    "firewall.decision.informs":
      "The assessment informs the approvers. It approves nothing: the four-eyes approval decides.",
    "firewall.decision.selectionInforms":
      "A selected rule joins its owner's next recertification campaign. A rule whose yearly review is due is always in it.",
    "firewall.decision.verdict": "Verdict",
    "firewall.decision.risk": "Risk",
    "firewall.decision.findings": "Findings",
    "firewall.decision.noFindings": "No findings.",
    "firewall.decision.by": "By {name}, flow {flow} v{version}",
    "firewall.decision.byDefault": "By the KNOTS default: {reason}",
    "firewall.decision.notAssessed": "Not assessed by a decision flow: {reason}.",
    "firewall.decision.unknownFinding": "A finding of kind {kind}.",
    "firewall.decision.reason.no_flow": "no decision flow in PROD",
    "firewall.decision.reason.ambiguous_flows": "more than one decision flow in PROD",
    "firewall.decision.reason.run_failed": "the decision flow failed",
    "firewall.decision.reason.no_record": "the decision flow said nothing",
    "firewall.decision.reason.record_rejected": "the decision flow's answer was rejected",
    "firewall.decision.reason.skipped": "the decision flow skipped it",
    "firewall.decision.reason.unknown": "unknown reason",

    "firewall.verdict.acceptable": "Acceptable",
    "firewall.verdict.review": "Review closely",
    "firewall.verdict.reject": "Reject",
    "firewall.verdict.unknown": "Cannot be judged",
    "firewall.verdict.selected": "Selected for recertification",
    "firewall.verdict.not_selected": "Not selected",
    "firewall.risk.low": "Low",
    "firewall.risk.medium": "Medium",
    "firewall.risk.high": "High",
    "firewall.risk.critical": "Critical",

    "firewall.change.overlap": "Rule #{policyId} matches part of the same traffic.",
    "firewall.change.conflict": "Rule #{policyId} overlaps and decides {action}.",
    "firewall.change.shadowed_by":
      "Rule #{policyId} matches all of this traffic first: the change has no effect.",
    "firewall.change.shadows":
      "The changed rule matches all traffic of rule #{policyId}, which never matches again.",
    "firewall.change.unused": "No hits in {windowDays} days: consider removing the rule.",
    "firewall.change.blocks_traffic":
      "{affectedFlows} flows from {affectedSources} sources in the last {windowDays} days would be denied.",
    "firewall.change.usage_unknown":
      "The traffic log could not be read: the impact of the change is unknown.",
    "firewall.change.rulebase_unknown":
      "The rule base could not be read: shadowing and conflicts are unknown.",
    "firewall.change.widens": "The change widens the rule: {dimension}.",
    "firewall.change.input_incomplete":
      "KNOTS could not describe the change completely, so it cannot be judged.",
    "firewall.dimension.enabled": "it switches the rule on",
    "firewall.dimension.sourceZone": "more source zones",
    "firewall.dimension.destinationZone": "more destination zones",
    "firewall.dimension.sources": "more sources",
    "firewall.dimension.destinations": "more destinations",
    "firewall.dimension.services": "more services",
    "firewall.dimension.action": "it accepts traffic the rule denies",

    "firewall.recert.orphaned": "No request ticket is recorded for the rule (orphaned).",
    "firewall.recert.unused": "The rule has not matched any traffic for {unusedDays} days.",
    "firewall.recert.any_any": "The rule allows any source to reach any destination.",
    "firewall.recert.owner_left": "The business owner {ownerId} has left.",
    "firewall.recert.review_due": "The yearly review was due on {nextReviewAt}.",
    "firewall.recert.input_incomplete":
      "KNOTS could not describe the rule completely, so it cannot be judged.",

    "firewall.propose.cardTitle": "Propose a firewall change",
    "firewall.propose.cardHint":
      "Change an existing rule (narrow, modify or remove it) or request a new one. You see what the change would do before anything is created.",
    "firewall.propose.changeRule": "Change a rule",
    "firewall.propose.newRule": "Request a new rule",
    "firewall.propose.chooseRule": "Rule",
    "firewall.propose.chooseRuleEmpty": "Choose a rule…",
    "firewall.propose.rulesError": "The rules could not be loaded.",
    "firewall.propose.rulesDenied": "You cannot read the firewall rules.",
    "firewall.propose.drawerButton": "Propose a change",
    "firewall.propose.title": "Propose a change to rule #{number} ({name})",
    "firewall.propose.kind": "Change",
    "firewall.propose.kind.narrow": "Narrow",
    "firewall.propose.kind.modify": "Modify",
    "firewall.propose.kind.disable": "Remove (disable)",
    "firewall.propose.kindHint.narrow":
      "Keep only part of what the rule allows today: fewer sources, destinations or services.",
    "firewall.propose.kindHint.modify":
      "Any other sources, destinations or services. A change that widens the rule is high risk.",
    "firewall.propose.kindHint.disable":
      "Switch the rule off. It can be switched on again; it is deleted after its recertification.",
    "firewall.propose.sourceTicket": "From work item",
    "firewall.propose.sources": "Sources (one address object per line: name and network)",
    "firewall.propose.destinations": "Destinations (one address object per line)",
    "firewall.propose.services": "Services (for example SMB, HTTPS)",
    "firewall.propose.addressHint":
      "For example Finance-Clients-Net 192.0.2.128/28. Only the lists you change are sent.",
    "firewall.propose.reason": "Reason (shown to the approvers)",
    "firewall.propose.preview": "Preview",
    "firewall.propose.previewing": "Working out what the change would do…",
    "firewall.propose.previewFirst":
      "Preview the change first. After any edit, preview it again before you submit.",
    "firewall.propose.submit": "Submit the proposal",
    "firewall.propose.cancel": "Cancel",
    "firewall.propose.created": "{id} created.",
    "firewall.propose.next":
      "The firewall team submits it for approval: first the rule owner, then an approver of the owner team. You cannot approve your own proposal.",
    "firewall.propose.open": "Open {id}",
    "firewall.propose.error.ticketRequired": "Name the work item the change comes from.",
    "firewall.propose.error.ticketInvalid": "Use a work item id such as SEC-INC-1234.",
    "firewall.propose.error.reasonRequired": "Give a reason.",
    "firewall.propose.error.reasonTooLong": "At most {max} characters.",
    "firewall.propose.error.tooMany": "At most {max} entries.",
    "firewall.propose.error.addressLine":
      "Line {line}: write a name and a network, for example Finance-Clients-Net 192.0.2.128/28.",
    "firewall.propose.error.addressName":
      "Line {line}: a name has letters, digits, dots, dashes and underscores only.",
    "firewall.propose.error.network":
      "Line {line}: the network must be in CIDR notation with zero host bits.",
    "firewall.propose.error.duplicate": "Each address object name only once.",
    "firewall.propose.error.service": "Service names are capital letters, for example SMB.",
    "firewall.propose.error.empty": "Name at least one.",
    "firewall.propose.error.noChange": "The proposal does not change the rule.",
    "firewall.propose.error.invalid": "The proposal is not valid.",
    "firewall.propose.error.forbidden":
      "You may not propose this: only who works the work item may, and only for rules you can see.",
    "firewall.propose.error.failed": "That did not work. Try again.",
    "firewall.propose.reason.not_narrowing":
      "A narrowing may only keep what the rule already allows. Choose Modify to widen it.",
    "firewall.propose.reason.no_change": "The proposal does not change the rule.",
    "firewall.propose.reason.unknown_service": "KNOTS does not know the ports of a service named.",
    "firewall.propose.reason.address_object_renamed":
      "An address object of this rule keeps its name with another network. Give the new network a new name, for example Finance-Clients-Net.",

    "firewall.preview.title": "What the change would do",
    "firewall.preview.nothingYet": "A preview: nothing is created until you submit.",
    "firewall.preview.changes": "Changes",
    "firewall.preview.field.sources": "Sources",
    "firewall.preview.field.destinations": "Destinations",
    "firewall.preview.field.services": "Services",
    "firewall.preview.field.enabled": "Rule",
    "firewall.preview.fromTo": "{before} → {after}",
    "firewall.preview.on": "on",
    "firewall.preview.off": "off",
    "firewall.preview.widens": "The change widens the rule.",
    "firewall.preview.reference":
      "KNOTS' reference check on the rule base and the traffic log of now. After you submit, KNOTS Simple Firewall Rule Management assesses the change for the approvers.",
    "firewall.preview.paths": "Paths before and after",
    "firewall.preview.noPaths": "The rule names no destination, so there is no path to show.",
    "firewall.preview.col.source": "Source",
    "firewall.preview.col.destination": "Destination",
    "firewall.preview.col.today": "Today",
    "firewall.preview.col.after": "After the change",
    "firewall.preview.destination": "{ip} port {port}",
    "firewall.preview.touched": "Rules it touches",
    "firewall.preview.rule": "#{number} {name}",
    "firewall.preview.orphaned": "Orphaned: no request ticket is recorded for this rule.",
    "firewall.preview.createdBy": "Created by",
    "firewall.preview.owner": "Business owner",
    "firewall.preview.team": "Technical owner team",
    "firewall.preview.nextReview": "Next review",
    "firewall.preview.reason": "Reason",
    "firewall.preview.none": "none",
    "firewall.path.implicitDeny": "Denied: no rule matches",
    "firewall.path.allowedBy": "Allowed by rule #{rule}",
    "firewall.path.deniedBy": "Denied by rule #{rule}",

    "firewall.request.title": "Request a new rule",
    "firewall.request.environment": "Environment",
    "firewall.request.sourceZoneId": "Source zone",
    "firewall.request.destinationZoneId": "Destination zone",
    "firewall.request.chooseZone": "Choose a zone…",
    "firewall.request.service": "Service",
    "firewall.request.chooseService": "Choose a service…",
    "firewall.request.justification": "Justification",
    "firewall.request.justificationStart": "Raised from {id}: ",
    "firewall.request.submit": "Submit the request",
    "firewall.request.previewTitle": "The path today, on port {port}",
    "firewall.request.noRule": "No rule matches today: a new rule is needed.",
    "firewall.request.alreadyAllowed":
      "Rule #{rule} already allows this path. Check whether a new rule is needed at all.",
    "firewall.request.denied":
      "Rule #{rule} denies this path today. A new rule above it conflicts with it.",
    "firewall.request.matching": "Rules that match this path",
    "firewall.request.conflict": "(denies: conflict)",
    "firewall.request.assessedLater":
      "The network security team designs the rule; the rule owner and an approver of the team approve it.",
    "firewall.request.previewFailed": "The path could not be analysed.",
    "firewall.request.created": "{id} created.",
    "firewall.request.next":
      "Network Security works the request: the owner of the destination and an approver of the team approve it.",
    "firewall.request.error.environment": "Choose an environment.",
    "firewall.request.error.zone": "Choose a zone.",
    "firewall.request.error.sameZone": "Source and destination must differ.",
    "firewall.request.error.service": "Choose a service.",
    "firewall.request.error.justification": "Give a justification.",

    "firewall.workflow.title": "Approval, push and verification",
    "firewall.workflow.state.open":
      "Proposed. The firewall team submits it for approval with the state controls above.",
    "firewall.workflow.state.waiting_for_approval": "Waiting for approval in the approvers' inbox.",
    "firewall.workflow.state.approved":
      "Approved. Someone of the owner team who did not approve it pushes it: preview the push first.",
    "firewall.workflow.state.rejected": "Rejected. Nothing is pushed.",
    "firewall.workflow.state.implemented":
      "Pushed to the firewall. Verify it: KNOTS reads the rule back and probes the paths.",
    "firewall.workflow.state.closed": "Verified and closed.",
    "firewall.workflow.fourEyes":
      "Four eyes: first the rule owner ({owner}), then an approver of the owner team. The requester ({requester}) can never approve.",
    "firewall.workflow.dryRun": "Preview the push (dry run)",
    "firewall.workflow.dryRunTitle": "The push would run these steps:",
    "firewall.workflow.step": "{action}: {message}",
    "firewall.workflow.dryRunFirst": "Preview the push first, then confirm it.",
    "firewall.workflow.confirm": "I checked the steps and confirm the push to the firewall.",
    "firewall.workflow.push": "Push to the firewall",
    "firewall.workflow.stepUp": "Verify with MFA",
    "firewall.workflow.stepUpBody":
      "A push to the firewall needs a fresh MFA. Nothing was pushed; push again afterwards.",
    "firewall.workflow.pushed.succeeded": "Pushed by {by}.",
    "firewall.workflow.pushed.failed": "The push by {by} failed. The change stays approved.",
    "firewall.workflow.verify": "Verify on the firewall",
    "firewall.workflow.verified.passed": "Verified by {by}: the firewall matches the proposal.",
    "firewall.workflow.verified.failed": "Verification by {by} found a mismatch.",
    "firewall.workflow.checkPassed": "Passed: {name}",
    "firewall.workflow.checkFailed": "Failed: {name}",
    "firewall.workflow.check.rule_matches_proposal": "the rule matches the approved proposal",
    "firewall.workflow.check.previous_source_denied": "a removed source no longer matches",
    "firewall.workflow.check.intended_source_allowed": "a kept source still matches",
    "firewall.workflow.reason.not_approved": "The change lacks independent approvals.",
    "firewall.workflow.reason.approver_cannot_implement": "Who approved a change may not push it.",
    "firewall.workflow.reason.confirmation_required": "Confirm the push first.",
    "firewall.workflow.reason.invalid_state": "Not possible in the change's current state.",
    "firewall.workflow.reason.address_object_conflict":
      "An address object of the same name exists on the firewall with another network.",
    "firewall.workflow.error.forbidden": "You may not do this for this change.",
    "firewall.workflow.error.unavailable": "The firewall cannot be reached. Try again later.",
    "firewall.workflow.error.failed": "That did not work. Try again.",
  },
} as const satisfies FeatureMessages;

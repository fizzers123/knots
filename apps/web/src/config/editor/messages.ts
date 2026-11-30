import type { FeatureMessages } from "../../i18n";

/**
 * Strings of the matrix editor (CF-031), under `config.editor.`. They join the catalog of
 * Admin → Access configuration through `src/config/messages.ts` (CF-030's file: see the
 * CF-031 report, "Contract change needed"). Terms follow docs/glossary.md and ADR 0017.
 */
export const editorMessages = {
  en: {
    "config.editor.page.title": "Matrix editor",
    "config.editor.page.intro":
      "Change a cell of the role × action matrix, a per-type read, an approval step or a team. The forms write the same YAML you would commit. Propose commits it as you and syncs it; the version then goes through TEST, owner approval and a second platform admin like any commit.",
    "config.editor.open": "Edit in the matrix editor",
    "config.editor.forbidden": "Only platform admins author access rules.",
    "config.editor.switchedOff":
      "The matrix editor is switched off in this deployment (VIBESOAR_CONFIG_UI_EDITOR). Commit the documents in git and sync them.",
    "config.editor.noBase":
      "No commit of the documents to edit from yet. Commit config/{domain}/ in git and sync it first.",
    "config.editor.base": "Editing the documents of version {version}, commit",
    "config.editor.base.status": "status",
    "config.editor.unsupported":
      "This part of the document is written in a form the editor does not rewrite. Change it in git.",

    "config.editor.section.actions": "Actions",
    "config.editor.section.actions.intro":
      "What each role may do and in which scope. A greyed value is inherited through extends; a change always writes the role's own grant.",
    "config.editor.section.reads": "Per-type reads",
    "config.editor.section.reads.intro":
      "Widens ticket.read (and so ticket.watch) for one ticket type, as GP-009 does for the firewall types.",
    "config.editor.section.approvals": "Approval steps",
    "config.editor.section.approvals.intro":
      "Steps run in order. The floors and who may never approve are code: a document below them is refused.",
    "config.editor.section.roleSets": "Role sets",
    "config.editor.section.attributes": "Teams and need-to-know",
    "config.editor.section.review": "Review and propose",

    "config.editor.matrix.caption": "Role × action: the scope in force",
    "config.editor.reads.caption": "Role × ticket type: the read in force",
    "config.editor.column.action": "Action",
    "config.editor.column.type": "Ticket type",
    "config.editor.cell.none": "—",
    "config.editor.cell.label": "{role}, {column}: {value}",
    "config.editor.cell.notGranted": "not granted",
    "config.editor.cell.inherited": "inherited from {role}",
    "config.editor.cell.changed": "changed",
    "config.editor.cell.refused": "refused",

    "config.editor.grant.legend": "{role} · {column}",
    "config.editor.grant.scope": "Scope",
    "config.editor.grant.none": "Not granted",
    "config.editor.grant.own": "The role's own grant in roles.yaml.",
    "config.editor.grant.inherited":
      "Inherited from {role}. A scope here becomes the role's own grant; to remove it, change {role}.",
    "config.editor.grant.denied": "Not granted: missing means denied.",
    "config.editor.grant.removeOwn": "Not granted (remove the own grant)",

    "config.editor.apply": "Apply",
    "config.editor.close": "Close",
    "config.editor.edit": "Edit",

    "config.editor.steps.caption": "Approval steps by risk class and request type",
    "config.editor.steps.subject": "Applies to",
    "config.editor.steps.steps": "Steps",
    "config.editor.steps.noSteps": "No step",
    "config.editor.steps.legend": "Steps of {subject}",
    "config.editor.steps.step": "Step {n}",
    "config.editor.steps.roles": "Who approves",
    "config.editor.steps.scope": "Among them",
    "config.editor.steps.listed": "the roles {roles}",
    "config.editor.steps.add": "Add a step",
    "config.editor.steps.remove": "Remove step {n}",
    "config.editor.steps.scope.any": "anyone holding the roles",
    "config.editor.steps.scope.assignment_group": "the work item's team",
    "config.editor.steps.scope.data_owner": "the data owner",
    "config.editor.steps.subject.actionRuns.low": "Action runs, low risk",
    "config.editor.steps.subject.actionRuns.medium": "Action runs, medium risk",
    "config.editor.steps.subject.actionRuns.high": "Action runs, high risk",
    "config.editor.steps.subject.actionRuns.critical": "Action runs, critical risk",
    "config.editor.steps.subject.actionRuns.blastRadiusStep": "Over the blast-radius limit",
    "config.editor.steps.subject.accessSession": "JIT access that is not auto-approved",
    "config.editor.steps.subject.reclassifyDowngrade": "Classification downgrade",
    "config.editor.steps.subject.requests": "Requests: {type}",

    "config.editor.roleSet.legend": "Role set {name}",

    "config.editor.teams.caption": "KNOTS teams and their IdP groups",
    "config.editor.teams.id": "Team",
    "config.editor.teams.name": "Name",
    "config.editor.teams.capability": "Capability",
    "config.editor.teams.idpGroups": "IdP groups",
    "config.editor.teams.legend": "Team {id}",
    "config.editor.teams.idpGroups.hint": "Group names separated by commas.",
    "config.editor.ntk.legend": "Need-to-know {topic}",
    "config.editor.ntk.roles": "Roles that may hold it",
    "config.editor.ntk.teams": "Teams that hold it",
    "config.editor.claim.label": "Clearance claim (IdP attribute)",

    "config.editor.review.none": "No change yet.",
    "config.editor.review.changed": "{count} changed documents",
    "config.editor.review.diff": "Changes in {path}",
    "config.editor.review.gap": "…",
    "config.editor.message.label": "Commit message",
    "config.editor.message.hint":
      "One paragraph, 10 to 500 characters: what changes and why. It is the commit message and goes into the audit record.",
    "config.editor.message.count": "{count} of 500 characters",
    "config.editor.message.short": "At least 10 characters.",
    "config.editor.message.long": "At most 500 characters.",
    "config.editor.message.control": "One paragraph without line breaks.",
    "config.editor.propose": "Propose",
    "config.editor.proposing": "Proposing…",
    "config.editor.discard": "Discard changes",

    "config.editor.result.committed":
      "Committed as you and synced: version {version} is {status}. Next, a platform admin deploys it to TEST with a justification.",
    "config.editor.result.mergeRequest":
      "Opened as merge request !{iid}. It becomes a version when it is merged and synced.",
    "config.editor.result.refused":
      "The compiler or an access suite refused the documents. Nothing was written. Fix what is listed and propose again.",
    "config.editor.result.commit": "Commit",
    "config.editor.failures.caption": "Refusals",
    "config.editor.failures.where": "Where",
    "config.editor.failures.reason": "Reason",
    "config.editor.failures.guardrail": "Guardrail",
    "config.editor.failures.case": "access case {id}",

    "config.editor.refusal.stale_base":
      "The documents changed in git since you opened the editor. Sync, then open the editor again: your changes are kept until you leave.",
    "config.editor.refusal.no_change": "The documents are unchanged.",
    "config.editor.refusal.not_a_document": "Only the domain's own documents can be proposed.",
    "config.editor.refusal.author_unmapped":
      "Your login cannot author a commit in this repository (VIBESOAR_FLOWS_AUTHOR_DOMAINS).",
  },
} satisfies FeatureMessages;

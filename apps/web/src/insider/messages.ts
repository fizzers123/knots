import type { FeatureMessages } from "../i18n";

/**
 * Strings of the insider case pages (AN-025, ADR 0029). Terms: insider risk case, subject,
 * pseudonym, trigger, reveal, reader, collection request (a review of existing logs),
 * extension (of the review date), review date, outcome, referral. `insider.masked.*` is a
 * text the API masks for a reader not cleared for the case (NFR-07, AN-063), shown from its
 * `masked` flag, never from the API's marker.
 */
export const messages = {
  en: {
    "insider.title": "Insider risk case",
    "insider.disclaimer":
      "Decision support, not legal advice. A case opens only from a recorded trigger, a person decides every step, and HR and Legal together reveal who it is about.",
    "insider.subjectIs": "The subject is {label}.",
    "insider.device": "{label}'s device {number}",
    "insider.loading": "Loading the case…",
    "insider.loadError": "The case could not be loaded.",
    "insider.notFoundTitle": "No insider risk case to show you",
    "insider.notFoundBody": "{ticketId} does not exist, or you are not one of its readers.",
    "insider.overdue": "Review overdue",
    "insider.overdueHint":
      "Past the review date: no new evidence until Legal extends it or the case closes.",
    "insider.saving": "Saving…",
    "insider.cancel": "Cancel",
    "insider.optional": "Optional",
    "insider.note": "Note (one line)",
    "insider.approve": "Approve",
    "insider.reject": "Reject",
    "insider.decisionSaved": "Your decision is recorded.",
    "insider.noteRequired": "Required: why the report does or does not justify an investigation.",
    "insider.outage":
      "Case actions are not available right now: the insider configuration cannot be loaded. Reading the case still works.",

    "insider.stub.intro":
      "You see that this case exists. Its trigger, subject, description, activity and evidence are for its readers only.",
    "insider.stub.loading": "Loading…",
    "insider.stub.rows": "Insider risk cases",
    "insider.stub.rowsIntro":
      "Insider risk cases of your lists: that they exist, their team, state and dates. Nothing of a case's subject is shown here.",
    "insider.stub.rowsError":
      "The insider risk cases could not be loaded. The work items above are not affected.",
    "insider.stub.more": "More insider risk cases match this view than are shown.",
    "insider.stub.caption": "Insider risk cases",

    "insider.cases.intro":
      "The insider risk cases you may see: that they exist, their team, state and dates. Open one for what you may read of it.",
    "insider.cases.status": "Show",
    "insider.cases.status.open": "Open cases",
    "insider.cases.status.closed": "Closed cases",
    "insider.cases.status.all": "All cases",
    "insider.cases.empty": "No insider risk case to show you.",
    "insider.cases.error": "The insider risk cases could not be loaded.",
    "insider.cases.more": "More insider risk cases match than are shown.",

    "insider.field.id": "ID",
    "insider.field.state": "State",
    "insider.field.team": "Team",
    "insider.field.assignee": "Assignee",
    "insider.field.unassigned": "Unassigned",
    "insider.field.classification": "Classification",
    "insider.field.opened": "Opened",
    "insider.field.openedBy": "Opened by",
    "insider.field.created": "Created",
    "insider.field.review": "Review date",
    "insider.field.legalEntity": "Legal entity",
    "insider.field.subject": "Subject",
    "insider.field.earlier": "Earlier cases about this subject",
    "insider.field.noEarlier": "None",
    "insider.field.holds": "Legal holds",
    "insider.facts": "Facts",
    "insider.state.open": "Open",
    "insider.state.investigating": "Investigating",
    "insider.state.referred": "Referred",
    "insider.state.closed": "Closed",
    "insider.classification.confidential": "Confidential",
    "insider.classification.cid": "Client identifying data",

    "insider.trigger.title": "Trigger",
    "insider.trigger.kind": "Kind",
    "insider.trigger.reference": "Reference",
    "insider.trigger.summary": "Summary",
    "insider.trigger.dlp_incident": "DLP incident",
    "insider.trigger.security_incident": "Security incident (the subject's own conduct)",
    "insider.trigger.hr_referral": "HR referral",
    "insider.trigger.whistleblowing_report": "Whistleblowing report",
    "insider.trigger.legal_request": "Legal request",
    "insider.trigger.recorded": "Recorded at opening; a trigger never changes.",

    "insider.description.title": "Description",
    "insider.description.none": "No description.",

    "insider.workflow.title": "Investigation",
    "insider.workflow.start": "Start the investigation",
    "insider.workflow.startHint": "You become the assignee unless someone of the team is.",
    "insider.workflow.whistleblowing":
      "A case from a whistleblowing report stays open until Legal has approved it.",
    "insider.workflow.refer": "Refer the case",
    "insider.workflow.referTo": "Refer to",
    "insider.workflow.referred_hr": "HR",
    "insider.workflow.referred_legal": "Legal",
    "insider.workflow.reference": "Reference of the receiving function",
    "insider.workflow.referenceRequired": "Give the receiving function's reference (one line).",
    "insider.workflow.closeNoFinding": "Close without a finding",
    "insider.workflow.rationale": "Rationale",
    "insider.workflow.rationaleHint":
      "Plain text, 20 to 2000 characters, written with the pseudonym. After the retention, only the stub, the trigger kind and the approvals remain.",
    "insider.workflow.closeReferred": "Close with the receiving function's outcome",
    "insider.workflow.receivingReference": "Their reference",
    "insider.workflow.receivingDate": "Recorded on",
    "insider.workflow.receivingHint": "Record their reference and date, never their content.",
    "insider.workflow.receivingRequired": "Give their reference and the date.",
    "insider.workflow.justificationRequired":
      "Write 20 to 2000 characters of plain text, without line breaks.",
    "insider.workflow.closedNote": "The case is closed. Every reveal of it has ended.",
    "insider.outcome.title": "Outcome",
    "insider.outcome.no_finding": "No finding",
    "insider.outcome.referred_hr": "Referred to HR",
    "insider.outcome.referred_legal": "Referred to Legal",
    "insider.outcome.recordedBy": "Recorded by {userId}",
    "insider.outcome.receiving": "Receiving function's reference {reference}, recorded on {date}",

    "insider.reveal.title": "Reveal of the subject",
    "insider.reveal.intro":
      "Only HR and then Legal, two different people, neither the requester nor a reader, reveal who the case is about, to the readers named here and for a limited time. They decide without the identity.",
    "insider.reveal.none": "No reveal was requested for this case.",
    "insider.reveal.request": "Request a reveal",
    "insider.reveal.reason": "Reason",
    "insider.reveal.reasonHint": "Plain text, 20 to 2000 characters, written with the pseudonym.",
    "insider.reveal.readers": "Further readers (logins, comma separated)",
    "insider.reveal.readersHint":
      "You are a reader anyway. At most 4 more people of the owning team, HR or Legal.",
    "insider.reveal.readersInvalid": "Give at most 4 logins, each once, without yourself.",
    "insider.reveal.duration": "Duration in days",
    "insider.reveal.durationHint": "1 to 30 days; 14 by default. A reveal never outlives the case.",
    "insider.reveal.durationInvalid": "Choose 1 to 30 days.",
    "insider.reveal.submit": "Ask HR and Legal",
    "insider.reveal.requested": "The reveal is requested. HR decides first, then Legal.",
    "insider.reveal.requestedBy": "Requested by {userId}",
    "insider.reveal.readersList": "Readers: {readers}",
    "insider.reveal.onlyRequester": "Readers: the requester only",
    "insider.reveal.days": "{days} days",
    "insider.reveal.hrApprovedBy": "HR approved: {userId}",
    "insider.reveal.legalApprovedBy": "Legal approved: {userId}",
    "insider.reveal.until": "Revealed until",
    "insider.reveal.fileReads": "Files downloaded under this reveal",
    "insider.reveal.noFileReads": "No file was downloaded under this reveal.",
    "insider.reveal.fileRead": "{userId} downloaded {fileName}",
    "insider.reveal.waitsFor.hr_case_officer": "Waits for HR's decision",
    "insider.reveal.waitsFor.legal_counsel": "Waits for Legal's decision",
    "insider.reveal.decideHr": "Decide the HR step",
    "insider.reveal.decideLegal": "Decide the Legal step",
    "insider.stage.requested": "Requested",
    "insider.stage.hr_approved": "HR approved, waits for Legal",
    "insider.stage.approved": "Revealed",
    "insider.stage.rejected": "Rejected",
    "insider.stage.expired": "Ended",

    "insider.banner.title": "Revealed to you",
    "insider.banner.text": "Revealed to you until {until} by {first} and {second}.",
    "insider.banner.loading": "Loading the identity…",
    "insider.banner.error": "The identity could not be loaded. The reveal may have ended.",
    "insider.banner.name": "Name",
    "insider.banner.user": "User",
    "insider.banner.audited": "Every read of the identity is recorded in the audit trail.",

    "insider.collection.title": "Reviews of existing logs",
    "insider.collection.intro":
      "A review of what existing logs already hold, over a past window, after Legal's approval. Real-time monitoring of the subject is not a KNOTS function.",
    "insider.collection.none": "No review was requested.",
    "insider.collection.request": "Request a review",
    "insider.collection.sources": "Sources (ids, comma separated)",
    "insider.collection.sourcesHint": "For example exchange-mailbox. At most 10.",
    "insider.collection.sourcesInvalid":
      "Give 1 to 10 source ids (lowercase letters, digits, dashes).",
    "insider.collection.from": "From",
    "insider.collection.to": "To",
    "insider.collection.windowInvalid": "The window ends after it starts, and in the past.",
    "insider.collection.window": "{from} to {to}",
    "insider.collection.submit": "Ask Legal",
    "insider.collection.requested": "The review is requested. Legal decides.",

    "insider.extension.title": "Extensions of the review date",
    "insider.extension.intro":
      "Legal extends the review date, each time by at most the review period. A case lasts at most 365 days.",
    "insider.extension.none": "No extension was requested.",
    "insider.extension.request": "Request an extension",
    "insider.extension.days": "Days",
    "insider.extension.daysInvalid": "Choose 1 to 90 days.",
    "insider.extension.submit": "Ask Legal",
    "insider.extension.requested": "The extension is requested. Legal decides.",
    "insider.extension.byDays": "By {days} days",
    "insider.extension.newReview": "New review date {date}",
    "insider.request.status.requested": "Waits for Legal",
    "insider.request.status.approved": "Approved",
    "insider.request.status.rejected": "Rejected",
    "insider.request.decidedBy": "Decided by {userId}",
    "insider.request.decide": "Decide",

    "insider.start.title": "Legal's approval to start",
    "insider.start.intro":
      "A case from a whistleblowing report leaves Open only after Legal approves. The report stays in the whistleblowing system; the request carries no text.",
    "insider.start.request": "Ask Legal to approve the start",
    "insider.start.requested": "Legal is asked. The case stays open until Legal decides.",
    "insider.start.none": "Legal has not been asked yet.",
    "insider.start.approved": "Legal approved the start. The investigation can begin.",
    "insider.start.waiting": "Waits for Legal's decision.",
    "insider.start.decide": "Decide the start",
    "insider.start.note": "Legal's note",

    "insider.evidence.title": "Evidence",
    "insider.evidence.intro":
      "What existing logs and the trigger hold, with the subject as its pseudonym. Raw rows are not served; files only to a holder of a running reveal.",
    "insider.evidence.attachments": "Files",
    "insider.evidence.noAttachments": "No files.",
    "insider.evidence.fileMeta": "{mediaType}, {size} bytes, scan {scan}",
    "insider.evidence.noDownload": "Download only from the evidence list, under a running reveal.",
    "insider.evidence.download": "Download {fileName}",
    "insider.evidence.notClean": "Not downloadable: not scanned clean.",
    "insider.evidence.downloadNote":
      "Each download is recorded in the audit trail and in the case's activity, and shown on your reveal.",
    "insider.evidence.signals": "Signals",
    "insider.evidence.noSignals": "No signals.",
    "insider.evidence.signalMeta": "{sourceId} · {kind} · {severity}",
    "insider.evidence.sections": "Enrichment",
    "insider.evidence.noSections": "No enrichment.",
    "insider.evidence.bronze": "Raw rows held as evidence: {count}",
    "insider.evidence.error": "The evidence could not be loaded.",

    "insider.activity.title": "Activity",
    "insider.activity.none": "No activity yet.",
    "insider.activity.error": "The activity could not be loaded.",
    "insider.activity.system": "System",
    "insider.activity.comment": "Comment",
    "insider.activity.commentHint":
      "Markdown. Write with the pseudonym; every name of the subject is replaced anyway. No files, no mentions.",
    "insider.activity.submit": "Comment",
    "insider.activity.empty": "Write a comment first.",
    "insider.activity.closed": "No new comments on a closed case or past the review date.",

    "insider.open.title": "Insider risk",
    "insider.open.button": "Open insider case",
    "insider.open.intro":
      "Open an insider risk case from this incident when the subject's own conduct is suspected. The case is linked to the incident, never its child; the incident's readers do not see it.",
    "insider.open.kind": "Trigger",
    "insider.open.reference": "Incident",
    "insider.open.subject": "Subject (a user of this incident's signals)",
    "insider.open.choose": "Choose…",
    "insider.open.noSubjects":
      "No user is named in this incident's signals. A case needs its subject in the trigger.",
    "insider.open.signalsError": "The incident's signals could not be loaded.",
    "insider.open.team": "Owning team",
    "insider.open.classification": "Classification",
    "insider.open.classificationHint":
      "Never below the incident's classification. A case from a client identifying incident is client identifying.",
    "insider.open.classificationRequired": "Choose the classification.",
    "insider.open.summary": "Why this incident concerns the subject",
    "insider.open.summaryHint":
      'Plain text, 20 to 2000 characters. Write "the subject", never the name: the case stores it pseudonymised.',
    "insider.open.description": "Description (markdown)",
    "insider.open.subjectRequired": "Choose the subject.",
    "insider.open.teamRequired": "Choose the owning team.",
    "insider.open.submit": "Open the case",
    "insider.open.created": "Insider risk case opened:",

    "insider.error.floor": "Refused by guardrail {floor} of ADR 0029.",
    "insider.error.alsoRefused": "Also refused",
    "insider.error.trigger_ueba_not_allowed":
      "Refused: a UEBA score, band, verdict or factor is never the trigger of a case (IRG1).",
    "insider.error.trigger_kind_not_enabled": "Refused: this trigger kind is not enabled.",
    "insider.error.watchlist_not_allowed":
      "Refused: no watching of a person. A review covers a past window only (IRG3).",
    "insider.error.subject_not_in_trigger":
      "Refused: the subject is not named in the trigger's signals or references (IRG4).",
    "insider.error.trigger_testing_mismatch":
      "Refused: a test incident opens only a test case (IRG5).",
    "insider.error.collection_window_too_long":
      "Refused: the window is longer than the configured maximum (IRG6).",
    "insider.error.one_subject_per_case": "Refused: one subject per case (IRG7).",
    "insider.error.legal_entity_not_covered":
      "Refused: the subject's legal entity is not covered by the insider guardrails (IRG8).",
    "insider.error.reveal_too_long": "Refused: the reveal is longer than allowed.",
    "insider.error.too_many_readers": "Refused: too many readers.",
    "insider.error.extension_too_long": "Refused: an extension is at most the review period.",
    "insider.error.case_too_long": "Refused: a case lasts at most 365 days.",
    "insider.error.trigger_not_by_person":
      "Refused: a case is opened by a person, never by automation (IRG2).",
    "insider.raise.title": "Classification",
    "insider.raise.atOpening":
      "Classified at the opening. A case rises with its trigger and is never lowered.",
    "insider.raise.byTrigger": "Raised from {from} to {to} because its trigger rose:",
    "insider.raise.byPerson": "Raised from {from} to {to} by {userId}.",
    "insider.raise.action": "Raise the classification",
    "insider.raise.hint":
      "Only upward, never lowered. Say why, for example the report outside KNOTS now carries client identifying data. Readers without clearance then read the case masked, and their reveals end.",
    "insider.raise.level": "New classification",
    "insider.raise.choose": "Choose…",
    "insider.raise.note": "Note",
    "insider.raise.submit": "Raise",
    "insider.raise.levelRequired": "Choose the new classification.",
    "insider.raise.noteRequired":
      "Required: why the case is raised (20 to 2000 characters, one line).",
    "insider.error.classification_not_raised":
      "Refused: a case's classification is only ever raised. Choose a level above its own (IR1).",
    "insider.error.classification_below_trigger":
      "Refused: a case is never classified below its trigger. Choose the trigger's classification or higher (IR1).",
    "insider.error.trigger_classification_unknown":
      "Refused: the trigger's classification is not known, so the case cannot be classified (IR1).",
    "insider.error.trigger_not_dlp":
      'Refused: this incident has no DLP signal. Choose "Security incident" if the subject\'s own conduct is suspected.',
    "insider.error.case_not_open": "Not possible: the case is no longer open.",
    "insider.error.case_not_investigating": "Not possible: the case is not being investigated.",
    "insider.error.case_not_referred": "Not possible: the case is not referred.",
    "insider.error.case_closed": "Not possible: the case is closed.",
    "insider.error.review_overdue":
      "Not possible: the review date has passed. Ask Legal for an extension first.",
    "insider.error.legal_approval_missing":
      "Not possible yet: a case from a whistleblowing report needs Legal's approval before it leaves Open.",
    "insider.error.legal_approval_not_required":
      "Not needed: only a case from a whistleblowing report needs Legal's approval to start.",
    "insider.error.legal_approval_given": "Legal approved the start already.",
    "insider.error.request_pending": "A request waits for Legal already.",
    "insider.error.note_required": "Write a note with the decision.",
    "insider.error.request_decided":
      "This request is decided already. The page shows its state now.",
    "insider.error.requester_is_reader": "You are a reader anyway: do not name yourself.",
    "insider.error.reader_not_allowed": "A reader is not of the owning team, HR or Legal.",
    "insider.error.named_reader": "A named reader never decides the reveal.",
    "insider.error.self_approval": "You asked for this, so another person decides it.",
    "insider.error.same_approver_twice": "The two steps are decided by two different people.",
    "insider.error.not_eligible_approver": "This step is not yours to decide.",
    "insider.error.already_decided": "This step is decided already.",
    "insider.error.insider_steps_missing":
      "The approval steps of insider cases are not configured.",
    "insider.error.out_of_scope": "Not permitted for you on this case.",
    "insider.error.classification": "Above your clearance.",
    "insider.error.no_rule": "Not permitted for your role.",
    "insider.error.pseudonymised_text_invalid":
      "The text is not valid once the subject's names are replaced. Shorten or rephrase it.",
    "insider.error.insider_config_unavailable":
      "Not available right now: the insider configuration cannot be loaded. Reading the case still works.",
    "insider.error.insider_subject_key_unavailable":
      "Not available right now: the case key cannot be read from the secrets provider.",
    "insider.error.not_found": "Not found, or not yours to see.",
    "insider.error.forbidden": "Not permitted.",
    "insider.error.unavailable": "Not available right now. Try again later.",
    "insider.error.invalid_response": "The answer could not be read.",
    "insider.error.other": "That did not work. Try again.",

    "insider.masked.label": "Masked",
    "insider.masked.reason": "Readable with the case's clearance only.",
  },
  de: {
    "insider.masked.label": "Maskiert",
    "insider.masked.reason": "Nur mit der Freigabestufe des Falls lesbar.",
  },
} satisfies FeatureMessages;

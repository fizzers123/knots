import type { FeatureMessages } from "../i18n";

export const messages = {
  en: {
    "access.card.title": "Privileged access",
    "access.card.intro":
      "Connect activates a time-limited role through PAM. This work item is the justification; step-up MFA still applies.",
    "access.card.loading": "Loading access sessions…",
    "access.card.error": "Access sessions could not be loaded.",
    "access.card.empty": "No access sessions on this work item yet.",
    "access.card.notForRole": "Not available for your role.",
    "access.card.sessions": "Sessions",
    "access.card.connectTargets": "Connect to",

    "access.rail.title": "Access",

    "access.connect.button": "Connect",
    "access.connect.buttonTo": "Connect to {target}",
    "access.connect.again": "Connect again",
    "access.connect.again.label": "Connect to {target} again",
    "access.connect.cancel": "Cancel",
    "access.connect.error": "The connection could not be started. Try again.",
    "access.connect.conflict": "A session for this target is already running or not allowed.",
    "access.connect.forbidden": "You are not allowed to connect to this target.",

    "access.stepUp.title": "Confirm with MFA",
    "access.stepUp.body":
      "Privileged access needs a fresh multi-factor sign-in. No role has been activated. After the sign-in you return here; then choose Connect again.",
    "access.stepUp.extendBody":
      "Extending privileged access needs a fresh multi-factor sign-in. The session was not changed.",
    "access.stepUp.action": "Verify with MFA",

    "access.steps.label": "Connection steps for {target}",
    "access.steps.justification": "Justified by work item {ticketId}",
    "access.steps.stepUp": "Step-up MFA",
    "access.steps.approval": "Approval, if the risk class requires it",
    "access.steps.activation": "Activate role {role} in {provider}",
    "access.steps.activationPending": "Activate role in PAM",
    "access.steps.connected": "Session open and recorded",
    "access.stepState.done": "done",
    "access.stepState.current": "in progress",
    "access.stepState.blocked": "action needed",
    "access.stepState.failed": "failed",
    "access.stepState.pending": "not started",

    "access.status.waiting_for_approval": "Waiting for approval",
    "access.status.activating": "Activating",
    "access.status.active": "Active",
    "access.status.ended": "Ended",
    "access.status.rejected": "Rejected",
    "access.status.announce": "Access to {target}: {status}",

    "access.endReason.user_ended": "Ended by user",
    "access.endReason.expired": "Expired",
    "access.endReason.ticket_resolved": "Work item resolved",
    "access.endReason.revoked": "Revoked",
    "access.endReason.failed": "Failed",

    "access.method.edr_live_response": "EDR live response",
    "access.method.rdp_via_pam": "RDP via PAM",
    "access.method.ssh_via_pam": "SSH via PAM",

    "access.session.label": "Access session to {target}",
    "access.session.target": "Target",
    "access.session.account": "Account",
    "access.session.role": "Role",
    "access.session.method": "Method",
    "access.session.provider": "PAM",
    "access.session.started": "Started",
    "access.session.expires": "Expires",
    "access.session.ended": "Ended",
    "access.session.endReason": "Reason",
    "access.session.recording": "Recording",
    "access.session.noRecording": "No recording",

    "access.countdown.label": "Time remaining",
    "access.countdown.expired": "Expired",
    "access.countdown.until": "until {time}",

    "access.extend.label": "Extend by",
    "access.extend.minutes": "{minutes} min",
    "access.extend.button": "Extend",
    "access.extend.max": "The 4 hour maximum is reached.",
    "access.extend.error": "The session could not be extended.",
    "access.end.button": "End session",
    "access.end.label": "End session to {target}",
    "access.end.error": "The session could not be ended. Try again.",
  },
} satisfies FeatureMessages;

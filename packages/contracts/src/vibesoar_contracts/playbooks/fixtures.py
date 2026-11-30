"""Valid and invalid examples for every playbook contract model, in their JSON form.

Same convention as ``vibesoar_contracts.fixtures``: every ``ContractModel`` in
``playbooks.models`` has at least one valid and one invalid example. Demo data only.
"""

from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.playbooks import models as m

type Json = dict[str, JsonValue]

RUN_ID = "3c9e1f2a-7b4d-4e6a-9c1b-2d3e4f5a6b7c"
ACTION_RUN_ID = "8d2f4a6c-1e3b-4c5d-a7e9-0f1a2b3c4d5e"

ACTION_STEP: Json = {
    "type": "action",
    "id": "isolate-device",
    "title": "Isolate the device",
    "actionId": "endpoint.isolate",
    "params": {"deviceIds": ["{{ inputs.deviceId }}"], "comment": "{{ ticket.id }}"},
}
APPROVAL_STEP: Json = {"type": "approval", "id": "approve-reimage", "title": "Approve reimage"}
CHILD_STEP: Json = {
    "type": "child_task",
    "id": "patch-task",
    "title": "Ask vulnerability management to patch 7-Zip",
    "ticketType": "vulnerability",
    "assignmentGroupId": "vulnerability-management",
    "taskTitle": "Patch 7-Zip on {{ inputs.deviceId }}",
}
CONDITION: Json = {"var": "inputs.otherDevices", "op": "not_empty"}
CONDITION_STEP: Json = {
    "type": "condition",
    "id": "other-devices",
    "title": "Other devices affected?",
    "when": CONDITION,
    "then": [
        {
            "type": "action",
            "id": "isolate-others",
            "title": "Isolate the other devices",
            "actionId": "endpoint.isolate",
            "params": {"deviceIds": "{{ inputs.otherDevices }}"},
        }
    ],
}
INPUT: Json = {"name": "deviceId", "title": "Infected device", "type": "entity_id"}
OVERLAY_TARGET: Json = {"connectorId": "external-soar", "externalPlaybookId": "pb-phishing-v3"}
DEFINITION: Json = {
    "id": "credential-stealer-response",
    "version": 1,
    "title": "Credential stealer response",
    "appliesTo": ["incident"],
    "inputs": [
        INPUT,
        {"name": "otherDevices", "title": "Other devices", "type": "entity_ids", "required": False},
    ],
    "steps": [ACTION_STEP, CONDITION_STEP, CHILD_STEP, APPROVAL_STEP],
}
OVERLAY_DEFINITION: Json = {
    "id": "phishing-overlay",
    "version": 1,
    "title": "Phishing triage in the external SOAR",
    "appliesTo": ["incident"],
    "mode": "overlay",
    "overlay": OVERLAY_TARGET,
}
STEP_STATE: Json = {
    "stepId": "isolate-device",
    "kind": "action",
    "title": "Isolate the device",
    "status": "waiting_for_approval",
    "actionId": "endpoint.isolate",
    "actionRunId": ACTION_RUN_ID,
    "targets": ["device:laptop-zh-0412"],
}
OVERLAY_RUN: Json = {
    "connectorId": "external-soar",
    "externalPlaybookId": "pb-phishing-v3",
    "externalRunId": "ext-0001",
    "status": "running",
}
RUN_REF: Json = {
    "id": RUN_ID,
    "playbookId": "credential-stealer-response",
    "playbookVersion": 1,
    "ticketId": "SEC-INC-48213",
    "startedBy": "rkeller",
    "inputs": {"deviceId": "device:laptop-zh-0412"},
}
RUN: Json = {
    "id": RUN_ID,
    "playbookId": "credential-stealer-response",
    "playbookVersion": 1,
    "ticketId": "SEC-INC-48213",
    "startedBy": "rkeller",
    "mode": "builtin",
    "status": "waiting_for_approval",
    "currentStepId": "isolate-device",
    "steps": [STEP_STATE],
}
PREVIEW_ITEM: Json = {
    "stepId": "isolate-device",
    "kind": "action",
    "title": "Isolate the device",
    "depth": 1,
    "willRun": True,
    "actionId": "endpoint.isolate",
    "connectorId": "defender-endpoint",
    "riskClass": "high",
    "params": {"deviceIds": ["device:laptop-zh-0412"]},
    "targets": ["device:laptop-zh-0412"],
    "blastRadiusLimit": 5,
    "approvalsNeeded": 1,
    "approvalReasons": ["risk class high"],
}
PREVIEW: Json = {
    "playbookId": "credential-stealer-response",
    "playbookVersion": 1,
    "ticketId": "SEC-INC-48213",
    "mode": "builtin",
    "items": [PREVIEW_ITEM],
    "targets": ["device:laptop-zh-0412"],
    "approvalsNeeded": 1,
    "ready": True,
}


def _with(base: Json, **changes: JsonValue) -> Json:
    return {**base, **changes}


VALID: dict[type[ContractModel], list[Json]] = {
    m.PlaybookInput: [INPUT, {"name": "dryRunOnly", "title": "x", "type": "boolean"}],
    m.Condition: [
        CONDITION,
        {"var": "ticket.priority", "op": "in", "value": ["high", "critical"]},
        {"var": "inputs.deviceId", "op": "equals", "value": "device:laptop-zh-0412"},
    ],
    m.ActionStep: [ACTION_STEP],
    m.ApprovalGateStep: [APPROVAL_STEP, _with(APPROVAL_STEP, approvals=2)],
    m.ChildTaskStep: [CHILD_STEP],
    m.ConditionStep: [CONDITION_STEP],
    m.OverlayTarget: [OVERLAY_TARGET],
    m.PlaybookDefinition: [DEFINITION, OVERLAY_DEFINITION],
    m.PlaybookStart: [
        {"playbookId": "credential-stealer-response", "idempotencyKey": "start-48213-0001"}
    ],
    m.PlaybookStepState: [STEP_STATE],
    m.PlaybookRunRef: [RUN_REF],
    m.PlaybookRun: [RUN, _with(RUN, mode="overlay", steps=[], overlay=OVERLAY_RUN)],
    m.OverlayRun: [OVERLAY_RUN],
    m.PlaybookPreviewItem: [PREVIEW_ITEM],
    m.PlaybookPreview: [PREVIEW],
}

INVALID: dict[type[ContractModel], list[Json]] = {
    m.PlaybookInput: [_with(INPUT, name="device_id"), _with(INPUT, type="script")],
    m.Condition: [
        {"var": "__import__('os')", "op": "equals", "value": 1},
        {"var": "inputs.deviceId", "op": "equals"},
        {"var": "ticket.priority", "op": "in", "value": "high"},
        {"var": "ticket.title", "op": "not_empty"},
    ],
    m.ActionStep: [
        _with(ACTION_STEP, actionId="isolate"),
        _with(ACTION_STEP, script="Remove-Item C:/"),
    ],
    m.ApprovalGateStep: [_with(APPROVAL_STEP, approvals=0), _with(APPROVAL_STEP, approvals=3)],
    m.ChildTaskStep: [_with(CHILD_STEP, ticketType="epic")],
    m.ConditionStep: [_with(CONDITION_STEP, then=[]), _with(CONDITION_STEP, when={})],
    m.OverlayTarget: [_with(OVERLAY_TARGET, connectorId="External SOAR")],
    m.PlaybookDefinition: [
        _with(DEFINITION, steps=[]),
        _with(DEFINITION, steps=[ACTION_STEP, ACTION_STEP]),
        _with(DEFINITION, inputs=[]),
        _with(DEFINITION, steps=[_with(ACTION_STEP, params={"x": "{{ ticket.title }}"})]),
        _with(DEFINITION, steps=[_with(ACTION_STEP, params={"x": "{{ 1 + 1 }}"})]),
        _with(DEFINITION, inputs=[INPUT, INPUT], steps=[ACTION_STEP]),
        _with(DEFINITION, overlay=OVERLAY_TARGET),
        _with(OVERLAY_DEFINITION, steps=[ACTION_STEP]),
        _with(DEFINITION, appliesTo=[]),
        _with(
            DEFINITION,
            steps=[
                _with(
                    CONDITION_STEP,
                    when={"var": "steps.isolate-device.status", "op": "equals", "value": "x"},
                ),
                ACTION_STEP,
            ],
        ),
    ],
    m.PlaybookStart: [{"playbookId": "credential-stealer-response", "idempotencyKey": "short"}],
    m.PlaybookStepState: [_with(STEP_STATE, status="done"), _with(STEP_STATE, branch="maybe")],
    m.PlaybookRunRef: [_with(RUN_REF, ticketId="INC-1"), _with(RUN_REF, playbookVersion=0)],
    m.PlaybookRun: [_with(RUN, status="paused")],
    m.OverlayRun: [_with(OVERLAY_RUN, status="unknown"), _with(OVERLAY_RUN, externalRunId="")],
    m.PlaybookPreviewItem: [_with(PREVIEW_ITEM, depth=0), _with(PREVIEW_ITEM, approvalsNeeded=-1)],
    m.PlaybookPreview: [{k: v for k, v in PREVIEW.items() if k != "ready"}],
}

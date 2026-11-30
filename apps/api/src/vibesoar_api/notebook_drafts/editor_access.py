"""``getEditorAccess``: the notebook editor's guard (NB-073, ADR 0022 E1 and E3).

nginx asks this route (``auth_request``) before it passes any request to the editor under
``/editor/``. 200 only for a principal who may author a notebook today, that is who holds
``notebook.deploy`` (the platform admins); 403 for everyone else; 401 without a session.
``PrincipalDep`` applies the session rules (15 minutes idle, 8 hours absolute, the
``acr`` claim) exactly as for every other route.

**No audit record per call.** nginx calls it for every editor request, the websockets,
scripts and images included: a record per call would flood the audit trail with noise
and hide what matters. That is acceptable because the route reads no business data and
changes nothing; it only answers whether the session may reach the editor. What the
editor session does is audited where it matters: opening a draft
(``notebook.draft_opened``), submitting and discarding it, and every life-cycle step
after. A refused call is still logged by the API's request log (status, no body).

**The person (NB-075).** A 200 names the person in ``X-Knots-Editor-Person`` (their user
id, nothing else). nginx passes it to the editor, whose person router starts one editor
per person with that person's own home (the Claude sign-in lives there and nowhere else,
ADR 0022 E5). A client cannot set it: nginx overwrites it with the guard's answer.

**Whether the editor runs (FT-001).** ``enabled`` is the install's ``KNOTS_EDITOR`` switch
(``NotebookDraftSettings.editor``), read from the settings and nothing else: the API never
probes ``/editor/``. The edit page shows the editor only when it is on, and otherwise says
how to turn it on. nginx looks at the status code only, so the guard answers the same way
with the editor on or off.

**Assistant sessions (NB-075).** With the ``ai-assistant`` switch on, the call also
records the person's finished Claude session reports (``assistant.record_sessions``):
counts only, at most one look per person and 10 s, and nothing when there is none.
"""

from typing import Annotated, Final

from fastapi import Depends, Response

from vibesoar_api.notebook_drafts import assistant
from vibesoar_api.notebook_drafts.settings import NotebookDraftSettings, get_draft_settings
from vibesoar_api.notebooks import rules
from vibesoar_api.tickets.deps import PrincipalDep, SessionDep
from vibesoar_contracts.notebooks import EditorAccess
from vibesoar_policy.model import Action, ResourceKind

PERSON_HEADER: Final = "X-Knots-Editor-Person"


async def get_editor_access(
    principal: PrincipalDep,
    session: SessionDep,
    settings: Annotated[NotebookDraftSettings, Depends(get_draft_settings)],
    response: Response,
) -> EditorAccess:
    rules.require(principal, Action.NOTEBOOK_DEPLOY, ResourceKind.NOTEBOOK_VERSION)
    response.headers[PERSON_HEADER] = principal.user_id
    if settings.ai_assistant == "on":
        await assistant.record_sessions(session, principal, settings)
    return EditorAccess(allowed=True, enabled=settings.editor == "on")


__all__ = ["PERSON_HEADER", "get_editor_access"]

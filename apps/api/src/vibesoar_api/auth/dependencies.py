"""FastAPI dependencies other modules use for privileged actions."""

from collections.abc import Callable
from datetime import timedelta
from typing import Annotated

from fastapi import Depends, Request

from vibesoar_api.auth.runtime import STATE_KEY, AuthRuntime, utc_now
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_contracts.enums import ErrorCode
from vibesoar_contracts.routes import API_PREFIX

STEP_UP_PATH = f"{API_PREFIX}/auth/step-up"


def require_step_up(max_age_seconds: int) -> Callable[[Request, Principal], Principal]:
    """Dependency factory: the caller must have re-authenticated with MFA recently.

    Use it on privileged endpoints (NFR-03), for example JIT access::

        @router.post("/...")
        async def connect(principal: Annotated[Principal, Depends(require_step_up(300))]): ...

    Answers 401 ``step_up_required`` with ``details.stepUpUrl`` when the last step-up is
    missing or older than ``max_age_seconds``. The web app sends the user to that URL and
    retries afterwards.
    """
    if max_age_seconds <= 0:
        raise ValueError("max_age_seconds must be positive")
    max_age = timedelta(seconds=max_age_seconds)

    def step_up_dependency(
        request: Request, principal: Annotated[Principal, Depends(get_principal)]
    ) -> Principal:
        runtime = getattr(request.app.state, STATE_KEY, None)
        now = runtime.clock() if isinstance(runtime, AuthRuntime) else utc_now()
        if principal.step_up_at is None or now - principal.step_up_at > max_age:
            raise ApiError(
                401,
                ErrorCode.STEP_UP_REQUIRED,
                "This action requires a fresh multi-factor sign-in",
                {"stepUpUrl": STEP_UP_PATH, "maxAgeSeconds": max_age_seconds},
            )
        return principal

    return step_up_dependency

"""Activity feed, comments, markdown preview and the outbox-to-activity consumer (VS-014)."""

from fastapi import FastAPI

from vibesoar_api.activity import attachments, ratelimit
from vibesoar_api.activity.router import router


def setup(app: FastAPI) -> None:
    """Give each app instance its own rate limiter, and read the attachment scanner
    settings (a value outside its bounds stops the start)."""
    ratelimit.install(app)
    attachments.install(app)


__all__ = ["router", "setup"]

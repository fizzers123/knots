"""The KNOTS default score of a directory user, without a decision (tools, tests).

Since SM-010 the rules live in ``rules.py`` (over the decision context of
``context.py``), the shipped decision flow ``flows/simple-ueba`` has the same rules as
its default parameters, and ``explain.py`` turns a record into what is stored. This
module keeps the per-factor functions over raw observations and :func:`score_user` /
:func:`score_all`, built on exactly that path, so a score here is the one the KNOTS
default would decide. Pure functions: no database, no connectors, no clock. An observation
of ``None`` means its source is not connected.
"""

from collections.abc import Sequence
from datetime import datetime
from zoneinfo import ZoneInfo

from vibesoar_worker.ueba import weights
from vibesoar_worker.ueba.context import (
    Sources,
    UebaContext,
    build_context,
    file_days,
    hr_items,
    malware_items,
    sign_in_days,
    sign_in_places,
)
from vibesoar_worker.ueba.explain import factor_of, restricted_placeholder, to_scored, total
from vibesoar_worker.ueba.models import (
    DailyFileActivity,
    DirectoryUser,
    Factor,
    HrSignal,
    MalwareAlert,
    Observations,
    PeerGroup,
    ScoredUser,
    SignIn,
)
from vibesoar_worker.ueba.peer_groups import build_peer_groups
from vibesoar_worker.ueba.rules import (
    bulk_downloads,
    default_record,
    hr_signals,
    malware,
    off_hours,
    unusual_location,
)

__all__ = [
    "bulk_download_factor",
    "hr_factor",
    "is_off_hours",
    "location_factor",
    "malware_factor",
    "off_hours_factor",
    "restricted_placeholder",
    "score_all",
    "score_user",
    "subject_of",
    "total",
]

_ZONE = ZoneInfo(weights.BUSINESS_TIMEZONE)
_SATURDAY = 5


def is_off_hours(at: datetime) -> bool:
    """Outside Monday to Friday, 07:00 to 19:00 in Zurich."""
    local = at.astimezone(_ZONE)
    if local.weekday() >= _SATURDAY:
        return True
    return not (weights.BUSINESS_START <= local.time() < weights.BUSINESS_END)


def subject_of(user_id: str) -> str:
    """The decision subject of a directory user."""
    return f"user:{user_id}"


def _context(now: datetime, **values: object) -> UebaContext:
    base: dict[str, object] = {
        "today": now.astimezone(_ZONE).date(),
        "window_days": weights.WINDOW_DAYS,
        "sources": Sources(sign_ins=True, file_activity=True, hr=True, endpoint=True),
    }
    base.update(values)
    return UebaContext.model_validate(base)


def _sources(**off: bool) -> Sources:
    flags = {"sign_ins": True, "file_activity": True, "hr": True, "endpoint": True}
    flags.update(off)
    return Sources.model_validate(flags)


def off_hours_factor(
    user_id: str, peers: Sequence[str], sign_ins: Sequence[SignIn] | None, now: datetime
) -> Factor:
    context = _context(
        now,
        sources=_sources(sign_ins=sign_ins is not None),
        sign_in_days=sign_in_days(user_id, sign_ins, now),
        peer_sign_in_days=[sign_in_days(p, sign_ins, now) for p in peers],
    )
    return factor_of(off_hours(context), context)


def bulk_download_factor(
    user_id: str,
    peers: Sequence[str],
    activity: Sequence[DailyFileActivity] | None,
    now: datetime,
) -> Factor:
    context = _context(
        now,
        sources=_sources(file_activity=activity is not None),
        file_activity=file_days(user_id, activity, now),
        peer_file_reads=sorted(
            f.files_read for p in peers for f in file_days(p, activity, now) if f.files_read
        ),
    )
    return factor_of(bulk_downloads(context), context)


def location_factor(
    user: DirectoryUser, peers: Sequence[str], sign_ins: Sequence[SignIn] | None, now: datetime
) -> Factor:
    """A place is usual if it is the user's office or a peer signed in from it."""
    peer_places = {
        place for p in peers for place in sign_in_places(p, sign_ins, now) if place is not None
    }
    context = _context(
        now,
        sources=_sources(sign_ins=sign_ins is not None),
        office=user.office,
        sign_in_places=sorted(
            sign_in_places(user.user_id, sign_ins, now), key=lambda p: (p is None, p or "")
        ),
        peer_places=sorted(peer_places),
    )
    return factor_of(unusual_location(context), context)


def hr_factor(user_id: str, signals: Sequence[HrSignal] | None, now: datetime) -> Factor:
    context = _context(
        now, sources=_sources(hr=signals is not None), hr_signals=hr_items(user_id, signals)
    )
    return factor_of(hr_signals(context), context)


def malware_factor(user_id: str, alerts: Sequence[MalwareAlert] | None, now: datetime) -> Factor:
    context = _context(
        now,
        sources=_sources(endpoint=alerts is not None),
        malware_alerts=malware_items(user_id, alerts, now),
    )
    return factor_of(malware(context), context)


def score_user(
    user: DirectoryUser,
    observations: Observations,
    peer_groups: dict[str, PeerGroup],
    now: datetime,
) -> ScoredUser:
    context = build_context(user, observations, peer_groups, now)
    record = default_record(subject_of(user.user_id), context)
    return to_scored(user.user_id, record, context, computed_at=now)


def score_all(observations: Observations, now: datetime) -> list[ScoredUser]:
    """Score every directory user. Peer groups come from the same directory snapshot."""
    groups = build_peer_groups(observations.users)
    return [
        score_user(user, observations, groups, now)
        for user in sorted(observations.users, key=lambda u: u.user_id)
    ]

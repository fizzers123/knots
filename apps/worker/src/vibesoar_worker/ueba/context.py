"""The decision context of one user: what KNOTS gives the decision flow (ADR 0016).

KNOTS collects (``collect.py``), resolves the peer group (``peer_groups.py``) and cuts the
observations to the window; the decision flow ``flows/simple-ueba`` (or, without one, the
KNOTS default in ``scoring.py``) turns the context into the score. The context holds
data, no judgement: which sign-in is off-hours, which file count is bulk, which place is
unusual is the flow's rule.

- **Window.** Only what happened in the last ``weights.WINDOW_DAYS`` days (sign-ins and
  malware by time, file activity by day), local time ``weights.BUSINESS_TIMEZONE``.
- **Sign-ins.** Successful ones only (an attacker's failed attempt is not the user's
  behaviour), per local day: the weekday and the first and last sign-in time
  (``HH:MM``). That is enough to judge any business-hours rule exactly and keeps the
  context small. Places are the distinct cities (``None``: unknown).
- **Peers.** The other members of the peer group, anonymous: their sign-in days, their
  places and their non-zero daily file counts. At most :data:`MAX_PEERS` (by login), and
  fewer if the context would exceed :data:`MAX_BYTES`.
- **Sources.** Which source was connected; a missing one is ``false`` with empty lists
  (the factor is then ``unavailable``, not zero risk). Sign-ins are ``false`` also for a
  user the sign-in source holds no account for (an on-premises account not synced to
  Entra ID), and such peers are left out of the peers' sign-in days and places: no
  account means no data, not "never signs in".
- **HR.** The user's own HR signals. The context is kept only while the decision is
  pending (ADR 0016 "Storage") and never logged; the factor is need-to-know ``hr``.

The context is canonical JSON (sorted lists), so its hash says whether anything changed:
KNOTS requests a new score only on new activity (:func:`context_sha256`).
"""

import hashlib
import json
from collections import defaultdict
from collections.abc import Sequence
from datetime import date, datetime, timedelta
from typing import Final
from zoneinfo import ZoneInfo

from pydantic import Field

from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_worker.ueba import weights
from vibesoar_worker.ueba.models import (
    DailyFileActivity,
    DirectoryUser,
    HrSignal,
    HrSignalKind,
    MalwareAlert,
    Observations,
    PeerGroup,
    SignIn,
)
from vibesoar_worker.ueba.peer_groups import peers_of

MAX_PEERS: Final = 30
MAX_BYTES: Final = 60 * 1024
"""Below the decision input's 64 KiB (``vibesoar_contracts.decisions.MAX_CONTEXT_BYTES``)."""
MAX_TEXT: Final = 200

_ZONE = ZoneInfo(weights.BUSINESS_TIMEZONE)
_TIME = r"^([01][0-9]|2[0-3]):[0-5][0-9]$"


class SignInDay(ContractModel):
    """The successful sign-ins of one local day."""

    day: date
    weekday: int = Field(ge=0, le=6)
    """Monday 0 to Sunday 6."""
    first: str = Field(pattern=_TIME)
    last: str = Field(pattern=_TIME)


class FileDay(ContractModel):
    day: date
    files_read: int = Field(ge=0, le=10_000_000)


class HrItem(ContractModel):
    kind: HrSignalKind
    effective_from: date
    effective_to: date | None = None


class MalwareItem(ContractModel):
    """A malware alert on the user's own device, oldest first."""

    day: date
    device: str = Field(min_length=1, max_length=MAX_TEXT)
    threat: str | None = Field(default=None, max_length=MAX_TEXT)


class Sources(ContractModel):
    sign_ins: bool
    file_activity: bool
    hr: bool
    endpoint: bool


class UebaContext(ContractModel):
    """``DecisionInput.context`` of the decision point ``ueba_user_risk``."""

    today: date
    """The local date the context was cut on."""
    window_days: int = Field(ge=1, le=366)
    office: str | None = Field(default=None, max_length=MAX_TEXT)
    peer_group: PeerGroup | None = None
    sources: Sources
    sign_in_days: list[SignInDay] = Field(default_factory=list, max_length=400)
    sign_in_places: list[str | None] = Field(default_factory=list, max_length=100)
    peer_sign_in_days: list[list[SignInDay]] = Field(default_factory=list, max_length=MAX_PEERS)
    """One list per peer (anonymous), also for peers without any sign-in."""
    peer_places: list[str] = Field(default_factory=list, max_length=500)
    file_activity: list[FileDay] = Field(default_factory=list, max_length=400)
    peer_file_reads: list[int] = Field(default_factory=list, max_length=MAX_PEERS * 400)
    """The peers' daily file counts above zero."""
    hr_signals: list[HrItem] = Field(default_factory=list, max_length=50)
    malware_alerts: list[MalwareItem] = Field(default_factory=list, max_length=50)


def _text(value: str, limit: int = MAX_TEXT) -> str:
    return value.strip()[:limit]


def _place(sign_in: SignIn) -> str | None:
    return _text(sign_in.city or "") or None


def _in_window(at: datetime, now: datetime) -> bool:
    return now - timedelta(days=weights.WINDOW_DAYS) <= at <= now


def sign_in_days(user_id: str, sign_ins: Sequence[SignIn] | None, now: datetime) -> list[SignInDay]:
    """The user's successful sign-ins in the window, per local day."""
    times: dict[date, list[datetime]] = defaultdict(list)
    for s in sign_ins or ():
        if s.user_id == user_id and s.success and _in_window(s.at, now):
            local = s.at.astimezone(_ZONE)
            times[local.date()].append(local)
    return [
        SignInDay(
            day=day,
            weekday=day.weekday(),
            first=min(at).strftime("%H:%M"),
            last=max(at).strftime("%H:%M"),
        )
        for day, at in sorted(times.items())
    ]


def sign_in_places(
    user_id: str, sign_ins: Sequence[SignIn] | None, now: datetime
) -> set[str | None]:
    return {
        _place(s)
        for s in sign_ins or ()
        if s.user_id == user_id and s.success and _in_window(s.at, now)
    }


def _sorted_places(places: set[str | None]) -> list[str | None]:
    return sorted(places, key=lambda p: (p is None, p or ""))


def file_days(
    user_id: str, activity: Sequence[DailyFileActivity] | None, now: datetime
) -> list[FileDay]:
    today = now.astimezone(_ZONE).date()
    start = today - timedelta(days=weights.WINDOW_DAYS)
    return sorted(
        (
            FileDay(day=a.day, files_read=a.files_read)
            for a in activity or ()
            if a.user_id == user_id and start <= a.day <= today
        ),
        key=lambda f: (f.day, f.files_read),
    )


def hr_items(user_id: str, signals: Sequence[HrSignal] | None) -> list[HrItem]:
    return sorted(
        (
            HrItem(kind=s.kind, effective_from=s.effective_from, effective_to=s.effective_to)
            for s in signals or ()
            if s.user_id == user_id
        ),
        key=lambda h: (h.effective_from, h.kind.value, h.effective_to or date.max),
    )[:50]


def malware_items(
    user_id: str, alerts: Sequence[MalwareAlert] | None, now: datetime
) -> list[MalwareItem]:
    own = sorted(
        (a for a in alerts or () if a.user_id == user_id and _in_window(a.at, now)),
        key=lambda a: (a.at, a.alert_id),
    )[-50:]
    return [
        MalwareItem(
            day=a.at.astimezone(_ZONE).date(),
            device=_text(a.device_name) or "unknown device",
            threat=_text(a.threat or "") or None,
        )
        for a in own
    ]


def has_sign_in_account(user_id: str, observations: Observations) -> bool:
    """Whether the sign-in source was read and holds an account for ``user_id``."""
    if observations.sign_ins is None:
        return False
    accounts = observations.sign_in_accounts
    return accounts is None or user_id in accounts


def build_context(
    user: DirectoryUser,
    observations: Observations,
    peer_groups: dict[str, PeerGroup],
    now: datetime,
) -> UebaContext:
    """The context of ``user`` from one collection (``Observations``)."""
    group = peers_of(user.user_id, peer_groups)
    peers = group[:MAX_PEERS]
    sign_ins = observations.sign_ins if has_sign_in_account(user.user_id, observations) else None
    sign_in_peers = [p for p in group if has_sign_in_account(p, observations)][:MAX_PEERS]
    peer_places: set[str] = set()
    for peer in sign_in_peers:
        peer_places |= {p for p in sign_in_places(peer, sign_ins, now) if p is not None}
    peer_reads = sorted(
        f.files_read
        for peer in peers
        for f in file_days(peer, observations.file_activity, now)
        if f.files_read
    )
    context = UebaContext(
        today=now.astimezone(_ZONE).date(),
        window_days=weights.WINDOW_DAYS,
        office=_text(user.office or "") or None,
        peer_group=peer_groups.get(user.user_id),
        sources=Sources(
            sign_ins=sign_ins is not None,
            file_activity=observations.file_activity is not None,
            hr=observations.hr_signals is not None,
            endpoint=observations.malware_alerts is not None,
        ),
        sign_in_days=sign_in_days(user.user_id, sign_ins, now),
        sign_in_places=_sorted_places(sign_in_places(user.user_id, sign_ins, now))[:100],
        peer_sign_in_days=[sign_in_days(peer, sign_ins, now) for peer in sign_in_peers],
        peer_places=sorted(peer_places)[:500],
        file_activity=file_days(user.user_id, observations.file_activity, now)[-400:],
        peer_file_reads=peer_reads[-(MAX_PEERS * 400) :],
        hr_signals=hr_items(user.user_id, observations.hr_signals),
        malware_alerts=malware_items(user.user_id, observations.malware_alerts, now),
    )
    return _bounded(context)


def _bounded(context: UebaContext) -> UebaContext:
    """Drop peers (the last first) until the context fits :data:`MAX_BYTES`."""
    while len(canonical(context)) > MAX_BYTES and context.peer_sign_in_days:
        context = context.model_copy(update={"peer_sign_in_days": context.peer_sign_in_days[:-1]})
    return context


def as_json(context: UebaContext) -> dict[str, JsonValue]:
    dumped: dict[str, JsonValue] = context.model_dump(mode="json", by_alias=True)
    return dumped


def canonical(context: UebaContext) -> bytes:
    return json.dumps(as_json(context), sort_keys=True, separators=(",", ":")).encode()


def context_sha256(context: UebaContext) -> str:
    return hashlib.sha256(canonical(context)).hexdigest()

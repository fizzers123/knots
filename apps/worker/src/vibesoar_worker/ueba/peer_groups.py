"""Peer groups from the Active Directory ``department`` and ``office`` attributes.

Users of the same department in the same office form one peer group, for example
"Finance ZH, Zurich". Users without a department share the group ``no-department``
of their office. Peer baselines are always taken from the *other* members, so a user is
never compared with themselves.
"""

import re
from collections import defaultdict
from collections.abc import Iterable

from vibesoar_worker.ueba.models import DirectoryUser, PeerGroup

NO_DEPARTMENT = "No department"
NO_OFFICE = "No office"


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "x"


def peer_group_key(user: DirectoryUser) -> tuple[str, str]:
    department = (user.department or "").strip() or NO_DEPARTMENT
    office = (user.office or "").strip() or NO_OFFICE
    return department, office


def build_peer_groups(users: Iterable[DirectoryUser]) -> dict[str, PeerGroup]:
    """Peer group of each user id."""
    members: dict[tuple[str, str], list[str]] = defaultdict(list)
    for user in users:
        members[peer_group_key(user)].append(user.user_id)
    result: dict[str, PeerGroup] = {}
    for (department, office), user_ids in members.items():
        group = PeerGroup(
            id=f"{_slug(department)}-{_slug(office)}"[:100].strip("-"),
            label=f"{department}, {office}",
            size=len(user_ids),
        )
        for user_id in user_ids:
            result[user_id] = group
    return result


def peers_of(user_id: str, groups: dict[str, PeerGroup]) -> list[str]:
    """The other members of the user's peer group, sorted."""
    own = groups.get(user_id)
    if own is None:
        return []
    return sorted(u for u, g in groups.items() if g.id == own.id and u != user_id)

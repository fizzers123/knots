"""The built-in score's factors, weights and thresholds. Change them here and in the README.

The score is the sum of five factors, each capped at its ``max_points``. The caps add up
to exactly 100, so "14 of 100" means 14 points out of the five caps. Nothing is learned
or hidden: every number below is the whole model.
"""

from datetime import time
from enum import StrEnum
from typing import Final

WEIGHTS_VERSION: Final = "ueba-lite-1"
"""Stored with every score, so a later change of weights is visible on old scores."""

WINDOW_DAYS: Final = 30
"""Behaviour is looked at over the last 30 days."""
ROLE_CHANGE_WINDOW_DAYS: Final = 90
"""A role change counts for 90 days after it took effect."""


class FactorId(StrEnum):
    OFF_HOURS_ACTIVITY = "off_hours_activity"
    BULK_DOWNLOADS = "bulk_downloads"
    UNUSUAL_SIGN_IN_LOCATION = "unusual_sign_in_location"
    HR_SIGNALS = "hr_signals"
    MALWARE_ON_OWN_DEVICE = "malware_on_own_device"


FACTOR_LABELS: Final[dict[FactorId, str]] = {
    FactorId.OFF_HOURS_ACTIVITY: "Off-hours activity",
    FactorId.BULK_DOWNLOADS: "Bulk downloads or staging",
    FactorId.UNUSUAL_SIGN_IN_LOCATION: "Unusual sign-in location",
    FactorId.HR_SIGNALS: "HR signals",
    FactorId.MALWARE_ON_OWN_DEVICE: "Malware on own device",
}

OFF_HOURS_POINTS_PER_DAY: Final = 6
"""Per day with off-hours activity above the peer group's median."""
OFF_HOURS_MAX: Final = 18
BUSINESS_TIMEZONE: Final = "Europe/Zurich"
BUSINESS_START: Final = time(7, 0)
BUSINESS_END: Final = time(19, 0)
"""Monday to Friday, 07:00 to 19:00 local time, is business time; everything else is off-hours."""

BULK_POINTS_PER_DAY: Final = 8
BULK_MAX: Final = 24
BULK_MIN_FILES: Final = 500
"""A day is bulk if the user read at least this many files ..."""
BULK_PEER_FACTOR: Final = 3
"""... and at least three times the peer group's median files per active day."""

LOCATION_POINTS_PER_PLACE: Final = 10
LOCATION_MAX: Final = 20

HR_NOTICE_PERIOD_POINTS: Final = 16
HR_ROLE_CHANGE_POINTS: Final = 8
HR_MAX: Final = 24

MALWARE_POINTS: Final = 14
MALWARE_MAX: Final = 14
MALWARE_CATEGORIES: Final = frozenset({"Malware", "Ransomware"})
"""An alert counts as malware if it names a threat family or has one of these categories."""

MAX_POINTS: Final[dict[FactorId, int]] = {
    FactorId.OFF_HOURS_ACTIVITY: OFF_HOURS_MAX,
    FactorId.BULK_DOWNLOADS: BULK_MAX,
    FactorId.UNUSUAL_SIGN_IN_LOCATION: LOCATION_MAX,
    FactorId.HR_SIGNALS: HR_MAX,
    FactorId.MALWARE_ON_OWN_DEVICE: MALWARE_MAX,
}
MAX_SCORE: Final = 100

RESTRICTED_FACTORS: Final = frozenset({FactorId.HR_SIGNALS})
"""Factors only readers with HR need-to-know see (NFR-07). They are never part of the public
score."""

MEDIUM_FROM: Final = 30
HIGH_FROM: Final = 60

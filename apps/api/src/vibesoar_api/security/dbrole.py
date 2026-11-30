"""Re-export of :mod:`vibesoar_db.dbrole`, where the role check lives (VS-011 review M6)."""

from vibesoar_db.dbrole import (
    APP_ROLE,
    AUDIT_ROLE,
    DANGEROUS_PREDEFINED,
    POSTURE_SQL,
    SCHEMAS,
    DbRolePosture,
    PostureCache,
    Probe,
    Service,
    Status,
    UnsafeDatabaseRoleError,
    Violation,
    database_probe,
    describe,
    violations_of,
)

__all__ = [
    "APP_ROLE",
    "AUDIT_ROLE",
    "DANGEROUS_PREDEFINED",
    "POSTURE_SQL",
    "SCHEMAS",
    "DbRolePosture",
    "PostureCache",
    "Probe",
    "Service",
    "Status",
    "UnsafeDatabaseRoleError",
    "Violation",
    "database_probe",
    "describe",
    "violations_of",
]

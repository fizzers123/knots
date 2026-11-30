"""Re-export of :mod:`vibesoar_db.rolecheck` (the startup role check of every service)."""

from vibesoar_db.rolecheck import DbRoleCheck, RoleCheckSettings, enforce_startup

__all__ = ["DbRoleCheck", "RoleCheckSettings", "enforce_startup"]

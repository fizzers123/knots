"""The mock world over HTTP (LV-010, ADR 0014).

A FastAPI service that serves the simulated products of Example Privatbank AG in their
vendors' API shapes, built from the in-process classes of ``vibesoar_connectors_mock``
(no second implementation), plus an admin API for tenants, injection, planting and
reset. See ``apps/mockworld/README.md``.
"""

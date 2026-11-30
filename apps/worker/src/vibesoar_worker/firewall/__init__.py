"""KNOTS Simple Firewall Rule Management in the worker (SM-011): the decision specs of
``firewall_change_risk`` and ``firewall_recertification`` (``decision_spec``).

Kept light on purpose: ``vibesoar_worker.flows.decisions`` imports ``decision_spec`` in
every process, also in the confined scenario child. The tasks that decide and project
the firewall decisions live in ``vibesoar_worker.firewall_decisions`` (see its
``README.md``).
"""

"""Automation rules (KN-014): "when this happens, run that response playbook", switched on
and off with four-eyes for risky rules. Evaluation runs in the worker
(``vibesoar_worker.flows.automations``). See ``README.md``."""

from vibesoar_api.automations.routes import router

__all__ = ["router"]

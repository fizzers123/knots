"""The replay and reprocess jobs (LY-020): registered on the worker's app, arguments
validated at the queue boundary (NFR-11)."""

import pytest
from pydantic import ValidationError

from vibesoar_worker.app import app
from vibesoar_worker.flows import replay, tasks


def test_the_replay_and_reprocess_tasks_are_registered_on_the_flows_queue() -> None:
    for name in (replay.REPLAY_TASK, tasks.REPROCESS_TASK):
        assert name in app.tasks
        assert app.tasks[name].queue == "flows"


def test_job_arguments_must_be_run_ids() -> None:
    with pytest.raises(ValidationError):
        replay.ReplayJob.model_validate({"shadow_run_id": "not-a-run"})
    with pytest.raises(ValidationError):
        tasks.ReprocessJob.model_validate({"run_id": "1; DROP TABLE"})
    assert tasks.ReprocessJob.model_validate({"run_id": "00000000-0000-4000-8000-000000000001"})

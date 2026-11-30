"""Procrastinate periodic task: poll the detection provider every two seconds.

Together with the processing time this keeps alert-to-ticket latency under five seconds.
``lock`` runs polls one after another; ``queueing_lock`` keeps at most one waiting. A
source with a declared rate budget is read less often: the poll keeps to its share of the
product's published limit (NB-094; Defender for Endpoint's 1,500 an hour is one read every
3.2 s), and the lookback window catches up what a skipped read would have seen.
"""

from vibesoar_worker.app import app
from vibesoar_worker.detection import runtime

TASK_NAME = "vibesoar.detection.poll"
QUEUE = "detection"
CRON = "* * * * * */2"
"""Every two seconds (the sixth column is seconds)."""
LOCK = "detection-poll"


@app.periodic(cron=CRON, periodic_id="detection-poll", queueing_lock=LOCK)
@app.task(name=TASK_NAME, queue=QUEUE, lock=LOCK)
async def poll_detection(timestamp: int) -> None:
    service = await runtime.get_service()
    await service.poll_once()

"""endpoint.isolate for Defender for Endpoint: find each machine by name, then isolate it.

A template action script (ADR 0018, CG15). It runs in the worker's sandbox, without a network, a
file system or an environment, and can only ask the broker for the requests its definition names in
``uses``. ``ctx.params`` are the kind's validated params (``IsolateParams``: ``deviceIds``,
``isolationType``, ``comment``). Every line must be reached by ``test_endpoint_isolate.py`` (100 %
line coverage). A refusal is a catalog code, never a value; a dry run only reads.
"""

from knots.connector import ActionContext, Refused


def run(ctx: ActionContext) -> None:
    done = []
    for device in ctx.params["deviceIds"]:
        found = ctx.request("machines_by_name", name=ctx.entity_key(device))
        if len(found.items) != 1:
            raise Refused("device_not_unique")
        if not ctx.dry_run:
            ctx.request(
                "machine_isolate",
                machineId=found.items[0]["id"],
                comment=ctx.params["comment"],
                isolationType=ctx.params["isolationType"],
            )
        done.append(device)
    ctx.result(targets=done, message="would isolate" if ctx.dry_run else "isolated")

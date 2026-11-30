"""endpoint.isolate for Defender for Endpoint: find each machine by name, then isolate it.

Version 2 of the demo (K16, ADR 0018 section 4). The script runs in the worker's sandbox,
without a network, a file system or an environment, and can ask the broker only for the
two requests its definition names in ``uses``. ``ctx.params`` are the kind's validated
params (``deviceIds``, ``isolationType``, ``comment``). A host name that matches no machine
is refused as unknown (``not_found``, what the product answers for an unknown machine), one
that matches more than one as ambiguous (``device_not_unique``), so a stale or ambiguous
name never isolates another laptop. A refusal is a code from the catalog, never a value. A
dry run only reads; the broker refuses a write in a dry run anyway.
"""

from knots.connector import ActionContext, Refused


def run(ctx: ActionContext) -> None:
    done = []
    for device in ctx.params["deviceIds"]:
        found = ctx.request("machines_by_name", name=ctx.entity_key(device))
        if not found.items:
            raise Refused("not_found")
        if len(found.items) > 1:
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

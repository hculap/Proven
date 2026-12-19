"""Independent, controller-invoked T02 and T06 acceptance checks."""

import os
import re


class Stale(ValueError):
    """The evidence cannot be attributed to this run."""


def controller_run_id(explicit):
    supplied = os.environ.get("PROVEN_RUN_ID")
    if explicit is not None and supplied is not None and explicit != supplied:
        raise Stale("Conflicting controller run IDs")
    run = explicit if explicit is not None else supplied
    if not run or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", run):
        raise Stale("Missing or invalid controller run ID")
    return run

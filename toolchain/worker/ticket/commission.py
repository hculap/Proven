"""An explicitly selected, unsigned build for commissioning a separate cache."""

from worker.ticket import provenance

RUN = 50929203742
REV = "b3531d8f3cf1ca2fad21f49038de7c055ab7fb07"
WORKER = "c98f560f8c7029dd5d1f641c8505fe7cba04a125c14ee5702c1d6dfc38f44af8"
SIDECAR = "6ef5614e4f1b428e6f7b0609092a0ac664e9e21cca63c2faba3dc96d39b00eb9"
ENGINE = {
    "name": "ticket-engine-1",
    "id": 17495623318,
    "size_in_bytes": 44477776,
    "digest": "sha256:b8738ed20127f4ecb57229b0b920ada0afac772d15106d6db9b40ef5b5e2c265",
}
RECORD = {
    "name": "ticket-rebuild-1",
    "id": 17495337485,
    "size_in_bytes": 2051808,
    "digest": "sha256:4ddaaae87bec248a18ab8b231aff48678ff4c91d5bdde0db2302f726d4b9387f",
}
ARCHIVES = {
    "worker": "ababd0fa742bc0e8d0b4020655ce2d304b90bacd1a3d5a9216a6e83712e30388",
    "evidence": "8d1d2d43b2c26cf37db66a0a2834103ba82ca168a7b41864d36f8069d89b0337",
}


def admission():
    return {
        "run": {
            "run": RUN, "commit": REV, "repository": "hculap/Proven", "attempt": 1,
            "branch": "feat/proven-native", "workflow": ".github/workflows/ticket-build.yml",
        },
        "engine": ENGINE,
        "record": RECORD,
        "archives": ARCHIVES,
        "worker": WORKER,
        "projection": provenance.PROJECTION,
        "sourceId": provenance.PROJECTED,
        "sidecar": SIDECAR,
        "delta": provenance.DELTA,
        "releaseCredit": False,
    }


def verify(get):
    summary = provenance.verify(get, SIDECAR)
    provenance.require(summary["artifacts"] == 627 and summary["changed"] == 115, "object census")
    return summary

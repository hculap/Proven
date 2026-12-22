"""Hosted, unsigned engineering exercise for the dual loopback boundary."""

import shutil
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(REPO), str(REPO / "toolchain/install-checks")]
from common import capture, fresh, parse, read, require, sha, tree, write

from toolchain.iteration.controls import DOMAIN, FIXTURE, reviewed
from toolchain.iteration.loopback import admission_profile as admission
from toolchain.iteration.appliance.review_lease import review as review_lease

TOOLS = [
    REPO / "tests/sdk/probes.py",
    HERE.parent / "probe.py",
    HERE.parent / "hostcost.py",
    HERE / "handoff_observer.py",
    HERE / "peer.py",
    HERE / "chain.py",
    HERE / "run.py",
]
NATIVE_TOOLS = [p for p in TOOLS if p.name != "peer.py"] + [
    HERE / "rust_run.py",
    HERE / "rust_receipts.py",
    REPO / "tests/sdk/developer/subjects.py",
    REPO / "tests/sdk/developer/cases.py",
]
PROFILE = "proven.loopback-probe.v1"
NATIVE = {"format": "proven.rust-peer.v1", "releaseCredit": False, "project": "hello"}
DRIVER = HERE.parent / "driver"
ACTION_TOOLS = TOOLS + [HERE / "runfiles.py",
    HERE / "pilot.py", DRIVER / "operator/roster.py", DRIVER / "operator/actions.py",
]
TICKET_TOOLS = TOOLS + [HERE / "runfiles.py", HERE / "pilot.py", HERE / "ticket_profile.py"] + [
    DRIVER / "ticket/operator" / f for f in ("actions.py", "roster.py", "tickets.py")
]


WIRE = (b"rust-peer-03\n", b"reload-02\n")


def selected(marker):
    if marker in (b"rust-peer-01\n", b"rust-peer-02\n", b"reload-01\n", *WIRE, *admission.MODES):
        return True
    require(not any(word in marker.lower() for word in (b"rust-peer", b"reload", b"admission")),
            "malformed native peer selector")
    return False


def exercise(root, sdk, build, manifest, session, controller):
    return _exercise(root, sdk, build, manifest, session, controller, None)


def commission(root, sdk, build, manifest, session, controller):
    from toolchain.iteration.loopback import commission_profile as policy

    marker = (REPO / "toolchain/worker/companion/trial.txt").read_bytes()
    require(marker == policy.MARKER, "unregistered library commissioning selector")
    return _exercise(root, sdk, build, manifest, session, controller, policy)


def restore(root, sdk, build, manifest, session, controller, approval):
    from toolchain.iteration.loopback import commission_profile as policy
    from toolchain.iteration.loopback import restore_profile as restoration

    selector = (REPO / "toolchain/worker/companion/restore-profile.txt").read_bytes()
    require(selector == restoration.MARKER, "unregistered library restoration selector")
    return _exercise(root, sdk, build, manifest, session, controller, policy,
                     approval=policy.checksum(approval))


def program(root, sdk, build, manifest, session, controller, approval):
    from toolchain.iteration.loopback import worker_observer as worker

    selector = (REPO / "toolchain/worker/companion/program-profile.txt").read_bytes()
    require(selector == worker.MARKER, "unregistered compiler Program selector")
    return _exercise(root, sdk, build, manifest, session, controller, None,
                     program_pin=worker.pin(approval))


def _exercise(root, sdk, build, manifest, session, controller, policy, *, approval=None,
              program_pin=None):
    restoring = approval is not None
    marker = policy.MARKER if policy else (HERE.parent / "rehearse.txt").read_bytes()
    if restoring:
        from toolchain.iteration.loopback import restore_profile as restoration

        marker = restoration.MARKER
    program_mode = program_pin is not None
    if program_mode:
        from toolchain.iteration.loopback import worker_observer as worker
        from toolchain.iteration.loopback import worker_review

        require(not policy and not restoring, "mixed compiler profiles")
        marker = worker.MARKER
    native = program_mode or bool(policy) or selected(marker)
    domain = marker in admission.MODES
    watch = marker in (b"reload-01\n", b"reload-02\n") or admission.MODES.get(marker) == "dev"
    wire = program_mode or marker in WIRE
    action = marker in (b"action-01\n", b"action-02\n", b"action-03\n", b"action-04\n")
    require(action or b"action-" not in marker.lower(), "malformed action selector")
    ticket = marker in (b"ticket-02\n", b"ticket-03\n", b"ticket-04\n")
    require(ticket or b"ticket-" not in marker.lower(), "malformed ticket selector")
    tools = TICKET_TOOLS if ticket else ACTION_TOOLS if action else NATIVE_TOOLS if native else TOOLS
    if program_mode:
        tools = [*tools, HERE / "worker_observer.py"]
    if policy:
        tools = [*tools, HERE / "commission.py", HERE / "commission_profile.py"]
        if restoring:
            tools.extend([HERE / "restore_run.py", HERE / "restore_profile.py"])
    if domain:
        tools = [*tools, *admission.additions(HERE)]
    if watch:
        tools = [*tools, HERE / "rust_reload.py"]
    if wire:
        tools = [*tools, HERE.parent / "graph_wire.py"]
    out = root / "evidence"
    controls = fresh(out / "controls")
    for path in (".bazelversion", ".bazelrc", "MODULE.bazel", "MODULE.bazel.lock"):
        shutil.copyfile(REPO / path, controls / path)
    if domain:
        require(sha(REPO / "docs/reviews/iteration-intent.md") == admission.INTENT,
                "different approved Admission intent")
        share = sdk / "share"
        item = reviewed(fresh(controls / "domain"), share, read(share / "projects.json")["policies"],
                        DOMAIN, "initial-returns-clause-examples")
        require(item["project"] == item["publication"] == admission.PROJECT,
                "different installed Admission authority")
    else:
        shutil.copyfile(FIXTURE, controls / "edit.json")
    (controls / "experiment.txt").write_bytes(
        marker if policy or wire or domain else b"ticket-02\n" if ticket else b"action-01\n" if action else
        b"reload-01\n" if watch else b"rust-peer-01\n" if native else b"loopback-02\n"
    )
    extra = {}
    if program_mode:
        extra["workerProgram"] = worker_review.settings(out, sdk, build, manifest, program_pin)
    if policy:
        pin = sha(out / "worker-components.json")
        require(sha(sdk / "share/locks/worker.json") == pin == build["componentsSha256"]
                and build["releaseCredit"] is manifest["releaseCredit"] is False
                and build["cliSha256"] == manifest["cliSha256"]
                and build["operatorSha256"] == manifest["operatorSha256"],
                "different commissioning assembly")
        extra["workerCommission"] = policy.settings(pin)
        if restoring:
            record = sha(out / "worker-restore.json")
            require(build["mode"] == "restoration" and approval == build["authorizationSha256"]
                    and record == build["restoreSha256"] == sha(sdk / "share/locks/worker-restore.json")
                    and sha(out / "worker-cache.json") == sha(sdk / "share/locks/worker-cache.json"),
                    "different restoration inputs")
            extra["workerCommission"]["mode"] = "restore"
            extra["workerRestoration"] = restoration.settings(record, approval)
    if wire:
        extra["warmGraphProto"] = {"format": "proven.warm-graph-proto.v1", "releaseCredit": False}
    if domain:
        extra.update(admission.grants(marker))
    elif watch:
        extra["reload"] = {"format": "proven.reload.v1", "releaseCredit": False, "project": "hello"}
    if action:
        from toolchain.iteration.loopback import action_study
        extra["rattleAction"] = action_study.inputs(REPO, DRIVER, controls)
    if ticket:
        from toolchain.iteration.loopback import action_study
        from toolchain.worker.ticket import acquire
        acquire.stage(acquire.ROOT, controls, out)
        extra["rattleTicket"] = action_study.inputs(REPO, DRIVER / "ticket", controls, ticket=True)
    inputs = {
        "format": "proven.iteration.v1",
        "session": session,
        "controller": controller,
        "revision": manifest["source"]["revision"],
        "sdkLockSha256": manifest["sdkLockSha256"],
        "cliSha256": manifest["cliSha256"],
        "inputs": tree(controls),
        "sealedSdk": {"format": "proven.sealed-sdk.v1", "releaseCredit": False},
        "loopbackProbe": {
            "format": PROFILE,
            "tools": {p.name: sha(p) for p in tools},
            "releaseCredit": False,
        },
        **({"rustPeer": NATIVE} if native and not domain else {}),
        **extra,
        "signed": False,
        "releaseCredit": False,
    }
    require(
        build["signed"] is False
        and len(tools) == len(inputs["loopbackProbe"]["tools"])
        and build["identity"]["revision"] == inputs["revision"]
        and build["sdkLockSha256"] == inputs["sdkLockSha256"],
        "different package",
    )
    if policy:
        lock = read(out / "sdk.lock.json", inputs["sdkLockSha256"])
        component = read(out / "worker-components.json", extra["workerCommission"]["componentsSha256"])
        if restoring:
            from toolchain.iteration.loopback import restore_review

            restore_review.preflight(out, inputs, marker, lock, component, approval)
        else:
            policy.check(inputs, marker, lock, component)
        del lock
    if program_mode:
        worker_review.preflight(out, inputs, marker, program_pin)
    pin = write(controls / "plan.json", inputs)
    before = tree(controls)
    write(out / "controls.json", before)
    raw = fresh(out / "result")
    state = fresh(root / "state")
    fresh(state / "tmp")
    try:
        job = capture(
            out,
            "guest",
            [
                "/bin/bash",
                "-p",
                HERE / "guest.sh",
                sdk,
                controls,
                state,
                raw,
                "endpoint",
                pin,
                *(["rust-peer-v1"] if native else []),
            ],
            allow=(0, 1, 5, 6),
            markers=True,
        )
    finally:
        if action or ticket:
            action_study.retain(state, out)
        if native:
            from toolchain.iteration.loopback.rust_review import retain

            retained = retain(state, out, inputs["sdkLockSha256"], wire=wire,
                              commission=bool(policy) and not restoring, program=program_mode)
        require(tree(controls) == before, "different controls")
    require(job["exit"] == 0, "incomplete loopback observation")
    log = (out / "guest" / "stdout").read_bytes().splitlines()
    require(len(log) >= 4, "missing enrollment records")
    measurement = review_lease(
        *(parse(line) for line in log[:3]),
        plan=inputs,
        plan_sha=pin,
        lease_sha=sha(HERE.parent / "appliance/lease.py"),
    )
    write(out / "lease-review.json", measurement)
    if program_mode:
        worker_review.finish(root, program_pin)
        return 0
    if restoring:
        restore_review.finish(root, approval)
        return 0
    if policy:
        from toolchain.iteration.loopback import commission_review

        commission_review.finish(root)
        return 0
    if domain:
        from toolchain.iteration.loopback.admission_replay import review

        checked = review(out, pin, inputs, retained, log)
        write(out / "admission-latency-review.json", checked)
        print("Unsigned Admission observation only", checked["criterion"], checked["elapsedNs"],
              "ns, over budget", checked["overBudget"], "ambiguous", checked["ambiguous"], flush=True)
        return 0
    if watch:
        from toolchain.iteration.loopback.reload_review import review

        checked = review(out, pin, inputs, retained, log)
        write(out / "reload-review.json", checked)
        print("Unsigned dev observation only", checked["elapsedNs"], "ns", flush=True)
        return 0
    if action or ticket:
        checked = action_study.review(raw, pin, inputs)
        write(out / "action-review.json", checked)
        print("Unsigned action study", checked["timesNs"], "ns", flush=True)
        return 0
    if native:
        from toolchain.iteration.loopback.rust_review import review

        checked = review(out, pin, inputs, retained, log)
        write(out / "rust-peer-review.json", checked)
        print("Unsigned native peer observation only", checked["elapsedNs"], "ns", flush=True)
        return 0
    for label in ("new", "generate-baseline", "generate-edited", "generate-broken", "generate-repair"):
        command = read(raw / label / "command.json")
        require(
            command["argv"][0] == "/sdk/bin/proven"
            and command["environment"]["PROVEN_SEALED_SDK"] == "1"
            and command["exit"] == 0,
            "unexpected CLI custody profile",
        )
    result = read(raw / "findings.json")
    require(
        result["releaseCredit"] is False
        and result["format"] == PROFILE
        and result["planSha256"] == pin
        and result["commands"]
        == [
            "baseline-graph",
            "upstream",
            "baseline",
            "edited-graph",
            "edited",
            "broken-graph",
            "broken",
            "repair-graph",
            "repair",
            "shutdown",
        ]
        and sorted(result["history"]) == ["baseline", "broken", "edited", "repair"],
        "different experiment",
    )
    print(
        "Commissioning observation only",
        {k: v["elapsedNs"] for k, v in result["history"].items()},
        "ns",
        flush=True,
    )
    return 0

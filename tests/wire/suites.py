"""Loopback scenarios for the separately checked production and diagnostic ELFs."""

from __future__ import annotations

import re
import select
import socket
import struct
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from . import corpus as c
from .local import Artifact, Log, Session, encoded, now, receive, sockets, tcp_rows
from .oracle import INITIAL, Stock, history
from .response import check_response, require

PHASE = 5.0  # PRD §05.2
OBSERVATION_SLACK = 0.25  # kernel timer and client scheduling, late observations only


def _expiry(name: str, elapsed: float) -> None:
    require(PHASE <= elapsed <= PHASE + OBSERVATION_SLACK, f"{name}: observed expiry at {elapsed:.3f}s")


def read_both(server: Session, stock: Stock, label: str) -> None:
    for item in (1, 2):
        server.exchange(c.inventory(f"{label}.read-{item}", stock, item))


def journey(log: Log, elf: Artifact, oas: bytes) -> dict:
    cases = list(c.journey(oas))
    with log.server(elf) as server:
        for case in cases[:-1]:
            server.exchange(case)
            if case.operation in ("reserve", "openapi") or case.status >= 400:
                read_both(server, case.stock, case.name)
    with log.server(elf) as restarted:
        restarted.exchange(cases[-1])
        read_both(restarted, INITIAL, "restart")
    return {"steps": len(cases)}


def inputs(log: Log, elf: Artifact, extension: bool) -> dict:
    cases = list(c.corpus(extension))
    for case in cases:
        # Every write attempt starts at a fresh S0. Crashes are detected even
        # on the very last vector, before the controlled shutdown.
        with log.server(elf) as server:
            server.exchange(case)
            read_both(server, case.stock, case.name)
            server.exchange(c.health(case.name + ".alive", case.stock))
    with log.server(elf) as server:
        for case in c.after_debit():
            server.exchange(case)
            read_both(server, case.stock, case.name)
    return {"vectors": len(cases), "malformedAfterDebit": True}


def schema(log: Log, elf: Artifact, oas: bytes) -> dict:
    with log.server(elf) as server:
        body = server.exchange(c.schema("byte-comparison", oas))
    (log.path / "openapi.http.json").write_bytes(body)
    return {"openapiBody": "T06/openapi.http.json"}


def _fragmentation(log: Log, elf: Artifact) -> int:
    case = c.inventory("split", INITIAL, 1, 3)
    for position in range(1, len(case.wire)):
        with log.server(elf) as server:
            server.exchange(case, split=position)
            read_both(server, case.stock, f"split-{position}")
    return len(case.wire) - 1


def _recover(server: Session, name: str, origin: float, stock: Stock) -> None:
    """N03 measures from interruption or the *absolute* phase deadline."""
    server.exchange(c.health(name + ".health", stock), limit=2)
    elapsed = now() - origin
    server.log.event("recovery", pid=server.pid, case=name, secondsFromDeadline=elapsed)
    require(elapsed <= 2, f"{name}: health took {elapsed:.3f}s from interruption/deadline")
    read_both(server, stock, name)


def _interrupted(
    server: Session, name: str, fragments: tuple[bytes, ...], *, timed: bool, interval: float = 1.1
) -> None:
    sent = bytearray()
    reply = bytearray()
    disposition = elapsed = None
    offsets = []
    # Start before connect to avoid mistaking a prompt accept for early expiry.
    started = now()
    try:
        with server.connected() as client:
            for index, chunk in enumerate(fragments):
                if sent:
                    server.await_partial_read(client.getsockname()[1])
                    delay = max(0, started + interval * index - now())
                    readable, _, _ = select.select([client], [], [], delay)
                    require(not readable, "early close or response during trickle")
                offsets.append(now() - started)
                client.sendall(chunk)
                sent.extend(chunk)
            if not timed:
                client.shutdown(socket.SHUT_WR)
            disposition = receive(client, reply, started + (6.5 if timed else 2))
        elapsed = now() - started
        require(not reply, "server replied to incomplete request")
        server.check_trace(b"PROVEN_TRACE - 0 0 0\n")
        if timed:
            _expiry(name, elapsed)
        _recover(server, name, started + (PHASE if timed else 0), INITIAL)
    finally:
        server.log.event(
            "interrupted",
            pid=server.pid,
            case=name,
            requestBase64=encoded(sent),
            fragments=[len(chunk) for chunk in fragments],
            sentAtSeconds=offsets,
            responseBase64=encoded(reply),
            close=disposition,
            phaseSeconds=elapsed,
            timed=timed,
        )


def _reset_incomplete(server: Session) -> None:
    wire = c.order(1, 3)[:-1]
    with server.connected() as client:
        client.sendall(wire)
        server.await_partial_read(client.getsockname()[1])
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        abort = now()
    observation = server.check_trace(b"PROVEN_TRACE - 0 0 0\n")
    server.log.event(
        "reset-incomplete", pid=server.pid, requestBase64=encoded(wire), observedTrace=observation
    )
    _recover(server, "reset-incomplete", abort, INITIAL)


def _lost_reply(server: Session) -> None:
    case = c.inventory("disconnect", INITIAL, 1, 3)
    with server.connected() as client:
        client.sendall(case.wire)
        client.settimeout(2)
        # Wait for the first byte to place the disconnect after commit. This
        # alone does not establish a failed write on the server.
        prefix = client.recv(1)
        require(prefix == b"H", "no start of HTTP response before disconnect")
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        abort = now()
    server.log.event(
        "disconnect", pid=server.pid, requestBase64=encoded(case.wire), responsePrefixBase64=encoded(prefix)
    )
    _recover(server, "disconnect", abort, case.stock)
    repeated = c.inventory("repeated-post", case.stock, 1, 3)
    server.exchange(repeated)
    read_both(server, (4, 4), "repeated-post")


def pressure(log: Log, fixture: Artifact) -> dict:
    """Checked diagnostic fixture exercises actual bounded writes after commit."""
    expiries = []
    releases = []
    with log.server(fixture) as server:
        for attempt, stock in enumerate(((7, 4), (4, 4)), 1):
            case = f"send-timeout-{attempt}"
            wire = c.post(c.GOOD)
            with server.connected(pressure=True) as client:
                recv_buffer = client.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
                # Delay completion on one request. A single shared 5 s
                # receive/send budget would then expire a second too early.
                if attempt == 1:
                    client.sendall(wire[:-1])
                    server.await_partial_read(client.getsockname()[1])
                    readable, _, _ = select.select([client], [], [], 1.1)
                    require(not readable, "early reply to incomplete pressure POST")
                start = now()
                client.sendall(wire[-1:] if attempt == 1 else wire)
                accepted = server.await_partial_read(client.getsockname()[1])
                # First corroborate the stall in the server's TCP queue.
                # Draining even one packet now would undo backpressure.
                time.sleep(max(0, start + PHASE - OBSERVATION_SLACK - now()))
                rows = tcp_rows(server.pid, sockets(server.pid))
                log.event(
                    "pressure-sockets",
                    pid=server.pid,
                    case=case,
                    rows=rows,
                    accepted=accepted,
                    elapsed=now() - start,
                )
                require(
                    any(row["inode"] == accepted and row["txBytes"] > 0 for row in rows),
                    "accepted socket not blocked with unsent or unacknowledged bytes",
                )
                trace = server.trace_line(start + 6.5, held=(accepted, start + PHASE))
                elapsed = now() - start
                match = re.fullmatch(rb"PROVEN_PRESSURE (\d+) (\d+) (\d+) timeout\n", trace)
                require(bool(match), f"unexpected send diagnostic {trace!r}")
                written, total, short = map(int, match.groups())
                require(0 < written < total and short > 0, "no observed partial send and expiry")
                _expiry(case, elapsed)
                # A marker alone is insufficient. Verify the accepted fd has
                # gone away while the peer remains open and entirely unread.
                server.settled(case + ".peer-open")
                released = now() - start
                _expiry(case + ".release", released)
                require(client.recv(1, socket.MSG_PEEK), "expected bytes before transport timeout")
                log.event(
                    "pressure",
                    pid=server.pid,
                    case=case,
                    requestBase64=encoded(wire),
                    receiverBuffer=recv_buffer,
                    sent=written,
                    total=total,
                    observedShortWrites=short,
                    elapsed=elapsed,
                    accepted=accepted,
                    releaseSeconds=released,
                    peerFd=client.fileno(),
                )
                _recover(server, case, start + PHASE, stock)
            expiries.append(elapsed)
            releases.append(released)
    return {"fixtureSha256": fixture.digest, "expiries": expiries, "releaseSeconds": releases}


def _pipeline(log: Log, elf: Artifact) -> None:
    with log.server(elf) as server:
        case = c.pipelined()
        server.exchange(case)
        read_both(server, case.stock, case.name)


def network(log: Log, elf: Artifact, fixture: Artifact | None) -> dict:
    split_count = _fragmentation(log, elf)
    for case in c.boundaries():
        with log.server(elf) as server:
            server.exchange(case)
            read_both(server, case.stock, case.name)
    _pipeline(log, elf)
    first = c.order(1, 3)
    with log.server(elf) as server:
        case = c.inventory("near-deadline", INITIAL, 1, 3)
        server.exchange(case, final_byte_at=PHASE - OBSERVATION_SLACK)
        read_both(server, case.stock, case.name)
    with log.server(elf) as server:
        _interrupted(server, "eof-headers", (first[:20],), timed=False)
        _interrupted(server, "eof-body", (first[:-1],), timed=False)
        _reset_incomplete(server)
        _interrupted(server, "idle", (), timed=True)
        _interrupted(server, "timeout-body", (first[:-1],), timed=True)
        _interrupted(server, "delayed-header", c.delayed_header(first), timed=True, interval=2.2)
        _interrupted(server, "trickle", (first[:-6], *[bytes([b]) for b in first[-6:-2]]), timed=True)
    with log.server(elf) as server:
        _lost_reply(server)
    return {
        "splitPositions": split_count,
        "pressure": pressure(log, fixture) if fixture else {"status": "NOT_RUN"},
    }


def extension_vectors(log: Log, elf: Artifact) -> dict:
    from .t13 import boundaries

    cases = list(c.eligibility())
    with log.server(elf) as server:
        read_both(server, INITIAL, "initial")
        for case in cases:
            server.exchange(case)
            read_both(server, case.stock, case.name)
    extra = list(boundaries())
    with log.server(elf) as server:
        read_both(server, INITIAL, "boundaries-initial")
        for case in extra:
            server.exchange(case)
            read_both(server, case.stock, case.name)
    queries = sum(case.operation != "reserve" for case in cases + extra)
    return {"queryVectors": queries}


def trace(log: Log, instrumented: Artifact, oas: bytes, extension: bool) -> dict:
    # Each exchange checks the independently expected operation and entry counts
    # in addition to the ordinary response. Mutants are checked by the controller.
    journey(log, instrumented, oas)
    vectors = inputs(log, instrumented, extension)
    _pipeline(log, instrumented)
    with log.server(instrumented) as server:
        _interrupted(server, "trace-eof-headers", (c.order(1, 3)[:20],), timed=False)
        _interrupted(server, "trace-eof-body", (c.order(1, 3)[:-1],), timed=False)
        _reset_incomplete(server)
        _interrupted(server, "trace-timeout", (c.order(1, 3)[:-1],), timed=True)
        valid = c.inventory("trace-split", INITIAL, 1, 3)
        server.exchange(valid, split=valid.wire.index(b"\r\n\r\n") + 3)
        read_both(server, valid.stock, valid.name)
    if extension:
        vectors.update(extension_vectors(log, instrumented))
    return {"traceSha256": instrumented.digest, **vectors}


def _race(server: Session) -> None:
    server.exchange(c.inventory("leave-one", INITIAL, 1, 9))
    read_both(server, (1, 4), "one-left")
    success = c.inventory("last-success", (1, 4), 1, 1)
    refused = c.inventory("last-refusal", (0, 4), 1, 1)
    barrier = threading.Barrier(2, timeout=2)

    def contender() -> tuple[bytes, str, int]:
        raw = bytearray()
        with server.connected() as client:
            barrier.wait()
            start = now()
            client.sendall(success.wire)
            disposition = receive(client, raw, start + 7)
        return bytes(raw), disposition, round(start * 1_000_000_000)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(contender) for _ in range(2)]
        answers = [f.result(timeout=12) for f in futures]
    outcomes = []
    for raw, disposition, start_ns in answers:
        # Either client may win. Validate both replies and the exact multiset.
        case = success if raw.startswith(b"HTTP/1.1 200 ") else refused
        record = server.log.expect(server.pid, case)
        try:
            check_response(case, raw)
            outcomes.append(case.status)
            record["matched"] = True
        finally:
            server.log.event(
                "contender", **record, sentNs=start_ns, close=disposition, responseBase64=encoded(raw)
            )
    require(sorted(outcomes) == [200, 409], f"last-unit race gave {outcomes!r}")
    read_both(server, (0, 4), "race")


def state(log: Log, elf: Artifact) -> dict:
    counts = Counter()
    with log.server(elf) as server:
        pid = server.pid
        before = server.settled("before-history")
        for number, (operation, item, quantity, expected) in enumerate(history(), 1):
            wire = c.request("GET", f"/inventory/{item}") if quantity is None else c.order(item, quantity)
            server.exchange(c.domain(f"history-{number:04}", wire, operation, expected))
            counts["read" if quantity is None else str(expected.status)] += 1
        after = server.settled("after-history")
        expected_counts = {"read": 600, "200": 14, "409": 186, "404": 100, "422": 100}
        require(counts == expected_counts and sum(counts.values()) == 1000, "incorrect T09 sequence")
        require(after <= before, "increase in process-owned sockets")
        read_both(server, (0, 0), "history-final")
    with log.server(elf) as other:
        _race(other)
    with log.server(elf) as restarted:
        read_both(restarted, INITIAL, "race-restart")
    return {
        "historyPid": pid,
        "requests": sum(counts.values()),
        "counts": dict(counts),
        "socketsBefore": before,
        "socketsAfter": after,
        "finalStock": [0, 0],
    }

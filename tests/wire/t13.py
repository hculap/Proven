"""One independent T13 session for the approved eligibility and depletion boundaries.

The original §11.1 vectors and base application remain separate. Use the
same requests and transitions for the production and diagnostic binaries.
"""

from collections.abc import Iterator

from .corpus import Case, order, request
from .oracle import INITIAL, Stock


def _query(name: str, stock: Stock, item: int, amount: int, expected: bool) -> Case:
    wire = request("GET", f"/inventory/{item}/can-reserve?quantity={amount}")
    return Case(name, wire, "can_reserve", 200, {"id": item, "can_reserve": expected}, stock, True)


def boundaries() -> Iterator[Case]:
    """Literal expected decisions from intent-v1 and §11.1, with no product imports."""
    for item, amount, eligible in (
        (1, 9, True),
        (1, 10, True),
        (1, 11, False),
        (2, 3, True),
        (2, 4, True),
        (2, 5, False),
    ):
        yield _query(f"boundary-{item}-{amount}", INITIAL, item, amount, eligible)

    one_empty = (0, 4)
    yield Case(
        "deplete-first",
        order(1, 10),
        "reserve",
        200,
        {"id": 1, "reserved": 10, "available": 0},
        one_empty,
        True,
    )
    yield _query("empty-first", one_empty, 1, 1, False)
    yield _query("other-still-full", one_empty, 2, 4, True)
    yield Case(
        "unknown-after-debit",
        request("GET", "/inventory/3/can-reserve?quantity=1"),
        "can_reserve",
        404,
        {"error": "unknown_product"},
        one_empty,
        True,
    )
    yield Case(
        "invalid-before-unknown-after-debit",
        request("GET", "/inventory/3/can-reserve?quantity=0"),
        "can_reserve",
        422,
        {"error": "invalid_input"},
        one_empty,
    )

    empty = (0, 0)
    yield Case(
        "deplete-second",
        order(2, 4),
        "reserve",
        200,
        {"id": 2, "reserved": 4, "available": 0},
        empty,
        True,
    )
    yield _query("empty-second", empty, 2, 1, False)
    yield _query("first-still-empty", empty, 1, 1, False)

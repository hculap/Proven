"""Independent, immutable model of PRD §§05.3, 09, 11.1 and A.1.

Use unbounded Python integers and select keys only after validation. The oracle
doesn't parse HTTP or read a manifest, generated artifacts or executable code.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import asdict, dataclass

Stock = tuple[int, int]
INITIAL: Stock = (10, 4)
LIMIT = 1_000_000
KEYS = (1, 2)


@dataclass(frozen=True)
class Decision:
    status: int
    body: dict[str, int | str | bool]
    stock: Stock
    entered: bool


def _in_range(n: object, lower: int, upper: int) -> bool:
    # True is an int subclass. A JSON boolean can never supply an ID.
    return type(n) is int and lower <= n <= upper


def decide(
    stock: Stock,
    operation: str,
    item: int | None,
    quantity: int | None = None,
    *,
    complete: bool = True,
) -> Decision:
    """Evaluate decoded candidates. None denotes a missing or unusable field."""
    if len(stock) != 2 or not all(_in_range(x, 0, LIMIT) for x in stock):
        raise ValueError(f"Outside the stock invariant: {stock!r}")
    if operation not in {"reserve", "get_inventory", "can_reserve"}:
        raise ValueError(f"Not an inventory operation: {operation!r}")

    has_quantity = operation != "get_inventory"
    values_ok = _in_range(item, 1, 65535) and (
        _in_range(quantity, 1, LIMIT) if has_quantity else quantity is None
    )
    if not complete or not values_ok:
        return Decision(422, {"error": "invalid_input"}, stock, False)

    amounts = dict(zip(KEYS, stock, strict=True))
    if item not in amounts:
        return Decision(404, {"error": "unknown_product"}, stock, True)

    available = amounts[item]
    if operation == "get_inventory":
        return Decision(200, {"id": item, "available": available}, stock, True)
    if operation == "can_reserve":
        return Decision(200, {"id": item, "can_reserve": quantity <= available}, stock, True)
    if available < quantity:
        return Decision(409, {"error": "insufficient_stock"}, stock, True)

    amounts[item] -= quantity
    receipt = {"id": item, "reserved": quantity, "available": amounts[item]}
    return Decision(200, receipt, (amounts[1], amounts[2]), True)


def history() -> Iterator[tuple[str, int, int | None, Decision]]:
    """Exactly the ten requests of §A.1 repeated 100 times, no extra probes."""
    cycle = ((1, None), (1, 1), (1, None), (2, None), (2, 1), (2, None), (1, 0), (3, 1), (1, None), (2, None))
    stock = INITIAL
    for _ in range(100):
        for item, quantity in cycle:
            operation = "get_inventory" if quantity is None else "reserve"
            decision = decide(stock, operation, item, quantity)
            yield operation, item, quantity, decision
            stock = decision.stock


def exact_witness() -> dict:
    """M-EXACT's arithmetic witness, independent of any verifier diagnostics."""
    old, item, quantity = INITIAL, 1, 3
    expected = decide(old, "reserve", item, quantity)
    before = old[item - 1]
    # The specified edit leaves the selected field unchanged on success.
    return {
        "propertyId": "V03",
        "source": "Proven-PRD.md §15.1",
        "before": old,
        "request": {"id": item, "quantity": quantity},
        "expected": asdict(expected),
        "mutantStock": old,
        "violatedEquality": {"left": before + quantity, "right": before},
    }


def witnesses() -> Iterator[dict]:
    """Inputs and expected outputs for direct (non-TCP) domain cross-checks."""
    for stock, item, quantity in (
        (INITIAL, 1, 3),
        (INITIAL, 1, 10),
        (INITIAL, 2, 5),
        (INITIAL, 3, 1),
        ((0, LIMIT), 2, LIMIT),
        (INITIAL, 2, 4),
        ((0, 0), 1, 1),
        ((LIMIT, LIMIT), 1, LIMIT),
        (INITIAL, 3, 0),
        *((INITIAL, 1, q) for q in (-1, 0, 1, 9, 11, LIMIT, LIMIT + 1)),
        *((INITIAL, i, 1) for i in (0, 2, 65535, 65536)),
    ):
        yield {
            "operationId": "reserve",
            "before": stock,
            "id": item,
            "quantity": quantity,
            "expected": asdict(decide(stock, "reserve", item, quantity)),
        }
    for item in (0, 1, 2, 3, 65535, 65536):
        yield {
            "operationId": "get_inventory",
            "before": INITIAL,
            "id": item,
            "expected": asdict(decide(INITIAL, "get_inventory", item)),
        }


if __name__ == "__main__":
    import json

    print(json.dumps({"witnesses": list(witnesses()), "M-EXACT": exact_witness()}, sort_keys=True))

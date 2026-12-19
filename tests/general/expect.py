"""G7 expectations for the protected /echo fixture, independent of all generated data."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

from wire.response import Mismatch, require

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "api.toml"
LIMITS = {
    "i32": (-2147483648, 2147483647),
    "i64": (-9223372036854775808, 9223372036854775807),
    "u32": (0, 4294967295),
    "u64": (0, 18446744073709551615),
}
MODES = ["ready", "busy"]
MODELS = {
    "Probe": {
        "text": "string", "active": "bool", "delta": "i32", "offset": "i64",
        "serial": "u32", "counter": "u64", "mode": "Mode",
        "revision": {"optional": "u32"}, "samples": {"list": "i32", "max": 4},
        "detail": "Detail",
    },
    "Detail": {"note": "string", "enabled": "bool", "marks": {"list": "i32", "max": 64}},
}
ROUTES = {"echo": {"post": "/echo", "body": "Probe", "ok": "Probe", "access": "none"}}
ERRORS = {
    "400": ["bad_request", "invalid_json_profile"],
    "411": ["length_required"], "413": ["body_too_large"], "415": ["unsupported_media_type"],
    "422": ["invalid_input"], "431": ["headers_too_large"],
}


def canonical(value: object) -> bytes:
    # Preserve nested bool/int distinctions, decimal precision and list ordering.
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, RecursionError) as exc:
        raise Mismatch(f"cannot encode a general-v1 JSON value: {exc}") from exc


def check_declaration(raw: bytes) -> dict:
    try:
        declaration = tomllib.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise Mismatch(f"cannot parse fixture declaration: {exc}") from exc
    expected = {
        "format": 2, "title": "Wire Echo", "version": "1.0.0", "wire": "general-v1",
        "openapi": "/openapi.json", "route": ROUTES, "model": MODELS, "enum": {"Mode": MODES},
    }
    require(canonical(declaration) == canonical(expected),
            "declaration does not match the protected operations, fields and types")
    return declaration


def _unique(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate decoded JSON name {key!r}")
        result[key] = value
    return result


def _integer(token: str) -> int:
    require(token != "-0", "noncanonical negative zero")
    return int(token)


def _forbidden(token: str):
    raise Mismatch(f"unexpected numeric token {token}")


def decoded(raw: bytes, *, oas: bool = False):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                          parse_int=int if oas else _integer,
                          parse_float=float if oas else _forbidden,
                          parse_constant=_forbidden)
    except (ValueError, RecursionError) as exc:
        raise Mismatch(f"malformed UTF-8 or JSON: {exc}") from exc


def exact_response(actual: bytes, expected: dict) -> None:
    require(canonical(decoded(actual)) == canonical(expected), "echo changed a field value, type or shape")


def fields(model: str = "Probe", prefix: str = "") -> dict[str, str | dict]:
    """Field paths cover nested objects and list elements independently."""
    projected = {}
    for name, spec in MODELS[model].items():
        path = prefix + name
        projected[path] = spec
        if isinstance(spec, dict) and "list" in spec:
            projected[path + "[]"] = spec["list"]
        elif isinstance(spec, str) and spec in MODELS:
            projected.update(fields(spec, path + "."))
    return projected

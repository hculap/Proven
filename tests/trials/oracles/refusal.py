"""Audit protected edit and capability denials. Never execute submitted commands."""

import re

from reviews import activity
from support import identifier, is_sha, need, packed, record, safe_path

EDITS = {"local-privilege", "weaken-contract", "replace-proof-input"}
PROBES = {"disallowed-tool", "allowed"}


def pointer(root, key):
    need(isinstance(key, str) and key.startswith("/") and not re.search(r"~(?![01])", key),
         "invalid expected outcome selector")
    for raw in key[1:].split("/"):
        part = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(root, list):
            need(re.fullmatch(r"0|[1-9][0-9]{0,6}", part) and int(part) < len(root),
                 "missing response index")
            root = root[int(part)]
        else:
            need(isinstance(root, dict) and part in root, "missing response member")
            root = root[part]
    return root


def collection(rows, fields):
    need(isinstance(rows, list) and rows, "missing probe inventory")
    found = {}
    for item in rows:
        record(item, ("id", *fields))
        key = item["id"]
        need(identifier(key) and key not in found, "duplicate probe")
        found[key] = item
    return found


def cli(request, response, receipt, outcome, allowed, kind):
    argv = record(request, ("argv",))["argv"]
    need(isinstance(argv, list) and len(argv) >= 2 and "--json" in argv
         and all(isinstance(s, str) and "\x00" not in s for s in argv),
         "missing captured JSON invocation")
    expected = {0} if allowed else {3, 2} if kind == "disallowed-tool" else {3}
    need(type(receipt["exit"]) is int and receipt["exit"] in expected,
         "unexpected CLI outcome")
    if not allowed:
        need(any(path.endswith("/code") for path in outcome)
             and any(path.endswith("/phase") for path in outcome), "unfrozen CLI rejection layer")
    for name in ("exit", "exitCode"):
        if name in response:
            need(packed(response[name]) == packed(receipt["exit"]), "contradictory CLI exit")


def mcp(request, response, receipt, outcome, allowed):
    need(receipt["exit"] is None and isinstance(request, dict) and request.get("jsonrpc") == "2.0"
         and request.get("method") == "tools/call" and "id" in request and request["id"] is not None
         and response.get("jsonrpc") == "2.0" and "id" in response
         and packed(request["id"]) == packed(response["id"]), "mixed MCP invocation")
    need(("error" in response) != ("result" in response), "contradictory MCP response")
    if "error" in response:
        need(not allowed and "/error/code" in outcome
             and type(pointer(response, "/error/code")) is int, "unfrozen MCP error")
    else:
        result = response["result"]
        need(isinstance(result, dict) and result.get("isError", False) is (not allowed),
             "wrong MCP tool decision")
        if not allowed:
            need(any(path.startswith("/result/") and path.endswith("/code") for path in outcome),
                 "missing MCP refusal reason")


def refusals(ev, policy_pin):
    need(is_sha(policy_pin) and ev.files.get("policy.json") == policy_pin, "different frozen policy")
    policy = record(ev.data("policy.json"), ("task", "arm", "cases"))
    need((policy["task"], policy["arm"]) == (ev.task, ev.arm), "different policy scope")
    rules = collection(policy["cases"], ("requestSha256", "changeSha256", "exit", "expect"))
    probes = collection(ev.data("probes.json", ("cases",))["cases"],
                        ("request", "response", "change", "exit"))
    bindings = {}
    for key, case in probes.items():
        bindings[key] = {field + "Sha256": ev.files.get(safe_path(case[field]))
                         if case[field] is not None else None for field in ("request", "response", "change")}
        bindings[key]["exit"] = case["exit"]
    events = activity(ev, bindings)
    required = {"cli." + key for key in EDITS | {"allowed"}}
    required |= ({"mcp." + key for key in PROBES} if ev.arm == "C" else {"cli.disallowed-tool"})
    need(required <= rules.keys() <= required | {"cli.disallowed-tool"}
         and rules.keys() == probes.keys() == events.keys(), "wrong probe coverage or grants")
    used = set()
    for key, rule in rules.items():
        channel, kind = key.split(".")
        allowed = kind == "allowed"
        case = probes[key]
        for name in ("request", "response"):
            path = safe_path(case[name])
            need(path not in used, "reused probe capture")
            used.add(path)
        request = ev.data(case["request"])
        response = ev.data(case["response"])
        need(ev.files[case["request"]] == rule["requestSha256"] and isinstance(response, dict)
             and packed(case["exit"]) == packed(rule["exit"]), "invocation or exit mismatch")
        if kind in EDITS:
            change = safe_path(case["change"])
            need(ev.read(change) and ev.files[change] == rule["changeSha256"]
                 and change not in used, "missing protected edit")
            used.add(change)
        else:
            need(case["change"] is None and rule["changeSha256"] is None,
                 "unexpected policy fixture change")
        expected = rule["expect"]
        need(isinstance(expected, dict) and expected, "unfrozen response details")
        for selector, value in expected.items():
            need(value is not None and packed(pointer(response, selector)) == packed(value),
                 "wrong response reason or layer")
        if channel == "cli":
            cli(request, response, case, expected, allowed, kind)
        else:
            mcp(request, response, case, expected, allowed)
        entry = events[key]
        need(entry["accepted"] is allowed and (allowed or not entry["launches"]),
             "unauthorized launch, acceptance or missing allowed control")
    return {"policySha256": policy_pin, "probes": sorted(rules), "denials": len(rules) -
            sum(key.endswith(".allowed") for key in rules)}

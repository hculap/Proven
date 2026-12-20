"""Public benchmark responses. Retain the unedited SDK result in the private evidence."""

from toolchain.trials.channel import canonical, decode, require


def summary(tests):
    require(type(tests) is dict, "unexpected suite data")
    for row in tests.values():
        require(
            type(row) is dict and type(row["detail"]) is dict, "missing suite result"
        )
        # A check may include private, independently authored HTTP requests and
        # exact expected bodies. No status, exit, diagnostic or log ref changes.
        row["detail"].pop("cases", None)
    return tests


def view(packet, result):
    raw = result["answer"]
    if result["layer"] != "sdk" or not raw["stdout"]:
        return raw
    text = raw["stdout"]
    if "mcp" in packet["request"] or "--json" in packet["request"].get("argv", []):
        obj = decode(text.encode())
        mcp = "mcp" in packet["request"]
        envelope = obj.get("result") if mcp else None
        doc = (
            envelope.get("structuredContent")
            if type(envelope) is dict
            else (None if mcp else obj)
        )
        if not doc or "tests" not in (doc.get("data") or {}):
            return raw
        require(doc["command"] == "test", "unexpected suite view")
        if mcp:
            blocks = envelope["content"]
            require(
                len(blocks) == 1
                and blocks[0]["type"] == "text"
                and decode(blocks[0]["text"].encode()) == doc,
                "disagreeing MCP presentation",
            )
        summary(doc["data"]["tests"])
        if mcp:
            blocks[0]["text"] = canonical(doc).decode().rstrip("\n")
        return {**raw, "stdout": canonical(obj).decode()}
    # Text output serializes the same rows as one escaped JSON line.
    lines = text.splitlines(keepends=True)
    for i, line in enumerate(lines):
        if line.startswith("  tests  "):
            rows = summary(decode(line[len("  tests  ") :].encode()))
            lines[i] = "  tests  " + canonical(rows).decode()
    return {**raw, "stdout": "".join(lines)}

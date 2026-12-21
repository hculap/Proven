"""Private graph-02 differential and enrolled full targeted graph comparison."""

import hashlib
import json
from collections import Counter
from graphlib import TopologicalSorter
from pathlib import Path

if __package__:
    from . import hostcost as h
else:
    import hostcost as h
from probes import parse, require, sha

# Counterbalance the two direct transports on separate edits. Every transition
# still regenerates the source, retires outputs, resets the original action
# index and executes a fresh build under hostcost.measure.
SAMPLES = tuple((name, True, False) for name in ("json1", "wire1", "wire2", "json2"))
FIRST = {
    "json1": "jsonproto",
    "wire1-baseline": "jsonproto",
    "wire1": "proto",
    "wire2-baseline": "jsonproto",
    "wire2": "proto",
    "json2-baseline": "proto",
    "json2": "jsonproto",
}
LIMIT = 8 * 1024 * 1024
SCHEMA = "2dc3deb978de08a4cd6b95b824b4c2d1801dbf945ab332877c419495b59e908c"

# All fields reachable from ActionGraphContainer in the pinned 9.3.1
# embedded_tools/src/main/protobuf/analysis_v2.proto. Index + 1 gives
# the field number. * means repeated, ? means explicitly optional.
FIELDS = {
    "ActionGraphContainer": (
        "artifacts:*Artifact actions:*Action targets:*Target "
        "depSetOfFiles:*DepSetOfFiles configuration:*Configuration "
        "aspectDescriptors:*AspectDescriptor ruleClasses:*RuleClass "
        "pathFragments:*PathFragment"
    ),
    "Artifact": "id:uint32 pathFragmentId:uint32 isTreeArtifact:bool",
    "Action": (
        "targetId:uint32 aspectDescriptorIds:*uint32 actionKey:string mnemonic:string "
        "configurationId:uint32 arguments:*string environmentVariables:*KeyValuePair "
        "inputDepSetIds:*uint32 outputIds:*uint32 discoversInputs:bool "
        "executionInfo:*KeyValuePair paramFiles:*ParamFile primaryOutputId:uint32 "
        "executionPlatform:string templateContent:string substitutions:*KeyValuePair "
        "fileContents:string unresolvedSymlinkTarget:string isExecutable:bool"
    ),
    "Target": "id:uint32 label:string ruleClassId:uint32",
    "RuleClass": "id:uint32 name:string",
    "AspectDescriptor": "id:uint32 name:string parameters:*KeyValuePair",
    "DepSetOfFiles": "id:uint32 transitiveDepSetIds:*uint32 directArtifactIds:*uint32",
    "Configuration": (
        "id:uint32 mnemonic:string platformName:string checksum:string isTool:bool "
        "fragments:*Fragment fragmentOptions:*FragmentOptions"
    ),
    "Fragment": "name:string fragmentOptionNames:*string",
    "FragmentOptions": "name:string options:*Option",
    "Option": "name:?string value:?string",
    "KeyValuePair": "key:string value:string",
    "ParamFile": "execPath:string arguments:*string",
    "PathFragment": "id:uint32 label:string parentId:uint32",
}
FIELDS = {
    name: tuple(field.split(":") for field in specs.split())
    for name, specs in FIELDS.items()
}


def varint(value):
    require(type(value) is int and 0 <= value < 2**32, "invalid graph integer")
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def length_field(index, data):
    return varint(index * 8 + 2) + varint(len(data)) + data


def fields(kind, row):
    require(type(row) is dict, "malformed graph row")
    seen = 0
    for index, (key, spec) in enumerate(FIELDS[kind], 1):
        if key not in row:
            continue
        seen += 1
        many = spec.startswith("*")
        values = row[key] if many else [row[key]]
        require(type(values) is list and values, "missing graph field value")
        scalar = spec.lstrip("*?")
        if spec == "*uint32":
            yield index, length_field(index, b"".join(map(varint, values)))
            continue
        for value in values:
            if scalar == "uint32":
                require(value != 0, "explicit default integer")
                encoded = varint(index * 8) + varint(value)
            elif scalar == "bool":
                require(value is True, "noncanonical graph boolean")
                encoded = varint(index * 8) + b"\x01"
            elif scalar == "string":
                require(
                    type(value) is str and (value or spec != "string"),
                    "invalid graph string",
                )
                encoded = length_field(index, value.encode("utf-8"))
            else:
                inner = b"".join(data for _, data in fields(scalar, value))
                encoded = length_field(index, inner)
            yield index, encoded
    require(seen == len(row), "unknown graph attribute")


ROOT = "ActionGraphContainer"


class Decoder:
    """Bounded decoder for the pinned, non-streamed ActionGraphContainer."""

    def __init__(self, data):
        self.data = data
        self.pos = 0
        self.budget = 500_000

    def read(self, end):
        value = 0
        for shift in range(0, 35, 7):
            require(self.pos < end, "truncated varint")
            byte = self.data[self.pos]
            self.pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                require(value < 2**32 and (not shift or byte), "invalid uint32")
                return value
        raise ValueError("overlong integer")

    def message(self, kind, end):
        row = {}
        last = 0
        while self.pos < end:
            self.budget -= 1
            require(self.budget >= 0, "oversize wire graph")
            index, form = divmod(self.read(end), 8)
            require(1 <= index <= len(FIELDS[kind]), "unknown protobuf field")
            name, spec = FIELDS[kind][index - 1]
            repeated = spec.startswith("*")
            scalar = spec.lstrip("*?")
            require(
                kind == ROOT or index >= last,
                "noncanonical nested field order",
            )
            last = index
            require(repeated or name not in row, "duplicate protobuf field")
            if spec in ("uint32", "bool"):
                require(form == 0, "wrong varint type")
                value = self.read(end)
                require(value and (spec != "bool" or value == 1), "invalid scalar")
                row[name] = True if spec == "bool" else value
                continue
            require(form == 2, "wrong length-delimited type")
            size = self.read(end)
            stop = self.pos + size
            require(stop <= end, "truncated protobuf field")
            if spec == "*uint32":
                require(size and name not in row, "invalid packed reference array")
                row[name] = []
                while self.pos < stop:
                    self.budget -= 1
                    require(self.budget >= 0, "too many references")
                    row[name].append(self.read(stop))
                continue
            if scalar == "string":
                require(size or spec != "string", "noncanonical empty string")
                value = self.data[self.pos : stop].decode("utf-8")
                self.pos = stop
            else:
                value = self.message(scalar, stop)
            if repeated:
                row.setdefault(name, []).append(value)
            else:
                row[name] = value
        return row


def index(rows):
    table = {row["id"]: row for row in rows}
    require(len(table) == len(rows) and 0 not in table, "ambiguous graph ID")
    return table


def assign(mapping, source, target):
    require(source not in mapping, "repeated graph identity")
    mapping[source] = target


def ordered(table, references):
    dag = {}
    for key, row in table.items():
        parents = references(row)
        require(all(p in table for p in parents), "dangling graph edge")
        dag[key] = parents
    return TopologicalSorter(dag).static_order()


def remap(graph, reference):
    """Produce a bijection witness, then rename just IDs in the wire graph.

    A missing or ambiguous anchor is a refusal. Full comparison of the
    renamed rows below is mandatory, including references and duplicates.
    """
    tables = {}

    def bind(kind, anchor, parents=None):
        left = index(reference.get(kind, []))
        right = index(graph.get(kind, []))
        by_key = {}
        for identifier, row in left.items():
            assign(by_key, anchor(row), identifier)
        names = tables[kind] = {}
        order = ordered(right, parents) if parents else right
        for identifier in order:
            row = right[identifier]
            if parents and "parentId" in row:
                row["parentId"] = names[row["parentId"]]
            mapped = by_key.pop(anchor(row), None)
            require(mapped is not None, f"unmatched {kind} anchor")
            row["id"] = names[identifier] = mapped
        require(not by_key, f"missing {kind} rows")

    def link(row, key, kind):
        if key in row:
            names = tables[kind]
            values = row[key] if key.endswith("Ids") else [row[key]]
            require(all(i in names for i in values), f"dangling {key}")
            mapped = [names[i] for i in values]
            row[key] = mapped if key.endswith("Ids") else mapped[0]

    bind("ruleClasses", lambda r: r["name"])
    for row in graph.get("targets", []):
        link(row, "ruleClassId", "ruleClasses")
    bind("targets", lambda r: r["label"])
    bind("configuration", lambda r: r["checksum"])
    bind("aspectDescriptors", lambda r: payload("AspectDescriptor", r, "id"))
    bind(
        "pathFragments",
        lambda r: (r.get("parentId"), r["label"]),
        lambda r: [r["parentId"]] if "parentId" in r else [],
    )
    for row in graph.get("artifacts", []):
        link(row, "pathFragmentId", "pathFragments")
    bind("artifacts", lambda r: r["pathFragmentId"])
    for row in graph["actions"]:
        link(row, "targetId", "targets")
        link(row, "configurationId", "configuration")
        link(row, "aspectDescriptorIds", "aspectDescriptors")
        link(row, "primaryOutputId", "artifacts")
        link(row, "outputIds", "artifacts")

    # Depsets can have identical definitions but different sharing. A
    # declared edge's position, anchored at an exact action, forces its ID.
    left = index(reference.get("depSetOfFiles", []))
    right = index(graph.get("depSetOfFiles", []))
    list(ordered(right, lambda r: r.get("transitiveDepSetIds", [])))
    roots = {}
    for row in reference["actions"]:
        key = payload("Action", row, "inputDepSetIds")
        ids = row.get("inputDepSetIds", [])
        require(roots.setdefault(key, ids) == ids, "ambiguous action roots")
    pending = []
    for row in graph["actions"]:
        key = payload("Action", row, "inputDepSetIds")
        require(key in roots, "different action payload")
        pending.extend(zip(row.get("inputDepSetIds", []), roots[key], strict=True))
    names = tables["depSetOfFiles"] = {}
    taken = set()
    while pending:
        source, target = pending.pop()
        require(source in right and target in left, "missing depset")
        if source in names:
            require(names[source] == target, "different depset sharing")
            continue
        require(target not in taken, "merged depset identities")
        taken.add(target)
        names[source] = target
        pending.extend(
            zip(
                right[source].get("transitiveDepSetIds", []),
                left[target].get("transitiveDepSetIds", []),
                strict=True,
            )
        )
    require(len(right) == len(names) == len(left), "unbound depset")
    for identifier, row in right.items():
        row["id"] = names[identifier]
        link(row, "directArtifactIds", "artifacts")
        link(row, "transitiveDepSetIds", "depSetOfFiles")
    for row in graph["actions"]:
        link(row, "inputDepSetIds", "depSetOfFiles")


def payload(kind, row, ignored):
    values = {key: value for key, value in row.items() if key != ignored}
    return b"".join(chunk for _, chunk in fields(kind, values))


def matched(data, wire, *, fixed_configurations):
    """Ignore outer emission order and local IDs only. Every edge survives."""
    require(0 < len(data) <= LIMIT and 0 < len(wire) <= LIMIT, "graph size")
    graph = parse(data)
    expected = Counter(fields(ROOT, graph))
    binary = Decoder(wire).message(ROOT, len(wire))
    require(graph.get("actions") and binary.get("actions"), "empty graph")
    if fixed_configurations:
        require(index(binary["configuration"]) == index(graph["configuration"]),
                "configuration IDs differ from serialized action records")
    remap(binary, graph)
    require(expected == Counter(fields(ROOT, binary)), "different action graph")
    return graph, binary


def compare(data, wire):
    graph, _ = matched(data, wire, fixed_configurations=False)
    return {key: len(graph.get(key, [])) for key, _ in FIELDS[ROOT]}


def enrolled(plan):
    item = plan["warmGraphProto"]
    require(
        plan["signed"] is False and plan["releaseCredit"] is False
        and plan["rustPeer"]["project"] == "hello"
        and plan["rustPeer"]["releaseCredit"] is False
        and plan["rustPeer"]["format"] == "proven.rust-peer.v1"
        and plan["sealedSdk"]["format"] == "proven.sealed-sdk.v1"
        and plan["sealedSdk"]["releaseCredit"] is False
        and {"rattleTicket", "rattleAction"}.isdisjoint(plan)
        and item == {"format": "proven.warm-graph-proto.v1", "releaseCredit": False}
        and item["releaseCredit"] is False
        and plan["loopbackProbe"]["tools"]["graph_wire.py"] == sha(Path(__file__)),
        "different unsigned warm graph profile or reader",
    )


def current(cold, wire=None):
    """The measured caller chooses the format. Never infer it from untrusted bytes."""
    require(hashlib.sha256(cold).hexdigest() ==
            "3fdade149357e464d908db93d754a25876151be60fac1fb5a38a91bf6ac406e7",
            "different cold graph")
    if wire is None:
        return cold
    _, binary = matched(cold, wire, fixed_configurations=True)
    # A parser view of this command only. Retain the exact protobuf separately.
    return json.dumps(binary, separators=(",", ":"), ensure_ascii=False).encode()


def regular(path):
    require(
        path.resolve(strict=True) == path
        and path.is_file()
        and path.stat().st_nlink == 1
        and path.stat().st_size <= LIMIT,
        "unexpected graph file",
    )
    return path


def pair(p, name, sources, outputs):
    require(
        name in FIRST
        and (p.INPUT / "experiment.txt").read_bytes() == b"graph-02\n"
        and p.RESULT == Path("/result")
        and p.MODULE == Path("/work/module")
        and p.TARGET == "//app:hello",
        "wrong graph control",
    )
    order = ["jsonproto", "proto"]
    if FIRST[name] == "proto":
        order.reverse()
    observations, files, commands = {}, {}, []
    for mode in order:
        sources()
        label = name + ("-graph" if mode == "jsonproto" else "-wire")
        folder = p.RESULT / label
        observations[mode] = h.invoke(
            p, label, "aquery", False, True, False, transport=mode
        )
        sources()
        require(
            not outputs.is_symlink()
            and (not outputs.exists() or not list(outputs.iterdir())),
            "app outputs restored during paired analysis",
        )
        commands.append(parse(regular(folder / "command.json").read_bytes()))
        files[mode] = regular(
            folder / ("program.json" if mode == "jsonproto" else "program.pb")
        )
        require(regular(folder / "stdout").stat().st_size == 0, "wrong graph stream")
    query, binary = observations["jsonproto"], observations["proto"]
    first, second = commands
    require(
        query["uuid"] != binary["uuid"]
        and query["pid"] == binary["pid"]
        and first["environment"] == second["environment"] == p.ENV
        and first["stopNs"] <= second["startNs"],
        "graph pairing or command order",
    )
    raw = {mode: file.read_bytes() for mode, file in files.items()}
    begin = h.now()
    rows = compare(raw["jsonproto"], raw["proto"])
    checked = h.now() - begin
    report = {
        "order": order,
        "schemaSha256": SCHEMA,
        "query": binary,
        "rows": rows,
        "bytes": {mode: len(data) for mode, data in raw.items()},
        "sha256": {
            mode: hashlib.sha256(data).hexdigest() for mode, data in raw.items()
        },
        "comparisonNs": checked,
        "releaseCredit": False,
    }
    confirm(p, name, report)
    return query, report


def confirm(p, name, report):
    require(
        name in FIRST
        and sha(regular(p.RESULT / (name + "-wire/program.pb")))
        == report["sha256"]["proto"]
        and sha(regular(p.RESULT / (name + "-graph/program.json")))
        == report["sha256"]["jsonproto"],
        "changed paired graph bytes",
    )

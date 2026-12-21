"""Private graph-01 differential. JSON remains the sole proof-plan input."""

import hashlib
from pathlib import Path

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


def compare(data, wire):
    """Match every wire byte against a deterministic encoding of JSON.

    Bazel can interleave fields of the outer container in its streaming
    writer. Preserve the exact order within each repeated field, including
    rows with unrelated actions and individual command or parameter words.
    Refuse alternate nested encodings, unknown tags and extra bytes.
    """
    require(0 < len(data) <= LIMIT and 0 < len(wire) <= LIMIT, "graph size")
    graph = parse(data)
    kind = "ActionGraphContainer"
    expected = {i: [] for i in range(1, len(FIELDS[kind]) + 1)}
    for index, encoded in fields(kind, graph):
        expected[index].append(encoded)
    counts = dict.fromkeys(expected, 0)
    offset = 0
    while offset < len(wire):
        index, form = divmod(wire[offset], 8)
        require(
            form == 2 and index in expected and counts[index] < len(expected[index]),
            "unknown or extra wire record",
        )
        row = expected[index][counts[index]]
        require(
            wire.startswith(row, offset),
            f"wire disagreement in {FIELDS[kind][index - 1][0]} row {counts[index]}",
        )
        offset += len(row)
        counts[index] += 1
    require(
        all(len(records) == counts[index] for index, records in expected.items()),
        "truncated wire graph",
    )
    return {key: counts[index] for index, (key, _) in enumerate(FIELDS[kind], 1)}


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
        and (p.INPUT / "experiment.txt").read_bytes() == b"graph-01\n"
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

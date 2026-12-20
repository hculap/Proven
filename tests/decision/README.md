# Independent acceptance protocol checks

[protocol.py](protocol.py) writes private requests and exact expected replies
from the [v1 grammar](../../acceptance/README.md), [G8](../../docs/POC-AGENT-SCOPE.md)
and [reviewed stage requirements](../../docs/reviews/aiv-design.md). The
fixtures use only the Python standard library. They import no Proven code,
generator, other test driver or reference implementation. A fresh process
receives each synthetic frame through stdin. No request names a real project,
approval or action. These tests confer no rights.

## What counts as a match

The v1 grammar requires one canonical response echoing version, stage, nonce
and request. A completed decision exits zero even on refusal. A framing error
exits 2 with no stdout. Any stderr, signal, timeout, unexpected exit, missing
or additional bytes fails the check. The expected reasons below are assigned
to the input cases by hand. The observed response cannot select its oracle.

| Category | Expectation and purpose |
| --- | --- |
| `reason-0` | Positive at the requested stage only, with all stage shapes, read-only discovery, an overlay with multiple insertions, approved writes, standalone checks, maximum identifiers and the frame ceiling. |
| `reason-1` | Authority takes precedence. Change grant, identity, primary effect, class, protected node, insertion, trusted or measured data. Mutate both snapshots where admissibility itself is under test. |
| `reason-2` | A validly encoded body cannot authorize a different phase. |
| `reason-3` | Reject wrong or absent proof roles, partial scope, stale identities, invalid seals even when all copies agree, and artifact failure concurrent with a failed test. |
| `reason-4` | Reject incorrect subjects, mixed runs, changed evidence, empty standalone selection, ineligible release and each omitted required key. Each omission also removes its trace so lengths still agree. |
| `framing` | Reject bad bytes, numeric overflow, bad tags, count expansion, truncation, surplus input and a valid frame one byte over the ceiling. |
| `host` | Expect numeric reason zero. Supply the corresponding real discrepancy to the trusted operator separately and require refusal there. |

The six `host-*` fixtures in [the driver](protocol.py) isolate the formal
boundary. A hidden dependency or insertion disappears from both projected
worlds. A proof log changes to another positive number. Reproduction input
identity drifts in both the trusted link and submitted role. A redundant
link carries an unrelated subject. A previous stage-3 request is repeated
verbatim. The last case repeats `stage-3` intentionally. Single-use checks
require durable state outside the one-shot numeric program.

## Run and replay

The [controller workflow](../../.github/workflows/controller.yml) authenticates
the [full-build pin](../../toolchain/cycle/acceptance.lock.json), prepares a
fresh workspace and invokes the following step on the measured Linux x86-64-v3
GitHub worker from `out/build`. The [worker script](../../toolchain/cycle/checker.sh)
also runs the separate Rust controller tests. Retain the full sealed output.

```bash
"$GITHUB_WORKSPACE/toolchain/guest.sh" "$GITHUB_WORKSPACE/toolchain/cycle/checker.sh"
```

For just the protocol step inside the same prepared guest, use a fresh
capture path. The pin must be authenticated independently of the offered
ELF. The runner requires an absolute direct executable path. The operator
provides immutable input storage, isolation and machine qualification.

```bash
set -eu
umask 077
repo=$(realpath ../..)
digest=$(python3 -IB -c 'import json,sys; print(json.load(open(sys.argv[1]))["programSha256"])' \
  "$repo/toolchain/cycle/acceptance.lock.json")
run_id=$(cat evidence/run-id)
python3 -IB "$repo/tests/decision/protocol.py" run --run-id "$run_id" \
  --binary "$PWD/checker/program" --sha256 "$digest" --out "$PWD/evidence/decision"
python3 -IB "$repo/tests/decision/protocol.py" replay --run-id "$run_id" \
  --sha256 "$digest" --out "$PWD/evidence/decision"
```

For development from the repository root, `vectors` records `NOT_RUN`.
Self-tests launch only Python. Use reviewed source and a private scratch path.

```bash
set -eu
umask 077
mkdir -p out/input/decision-review
export TMPDIR="$PWD/out/input/decision-review"
scratch=$(mktemp -d "$TMPDIR/dry-XXXXXXXX")
python3 -IB tests/decision/test_protocol.py -v
python3 -IB tests/decision/protocol.py vectors --run-id local-dry --out "$scratch/vectors"
```

Each case retains `stdin`, `expected` and, on execution, raw `stdout`
and `stderr`. The ledger `cases.jsonl` includes status, timings and
digests. `summary.json` binds that ledger, driver, checker and run.
`replay` regenerates every expectation, compares raw files, metadata,
counts and the exact directory contents. It executes no checker.
Authenticate the whole archive and expected IDs before replay. A
self-consistent local directory alone cannot establish provenance.

The [independent review](../../docs/reviews/checker-verification.md)
identifies the captured native results. The [consumer proposal](consumers.md)
specifies the additional AG05 controls through the actual CLI, MCP and CI.

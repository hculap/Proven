# Specification comparison for SI01 and SI03

For the R4 generation changes use the [framework supplement](FRAMEWORK.md)
with the historical inputs below. It retains the original pins and requires
an additional digest from an independent operator.
The [0.1.4 comparison](RELEASE-014.md) and [0.1.5 comparison](RELEASE-015.md)
extend this chain. Each requires fresh measurements and its own external review.

[The owner reviewed the intent](../../docs/reviews/owner-decisions.md#expanded-operation-intent)
at `5a6e00d2efa708ff7462b4469e13e8ed6258f393`. [The independent
technical review](../../docs/reviews/intent-technical.md) describes the
limits of that decision. The owner did not approve these comparison programs,
any new formula or a trial submission by approving the intent.

Use an operator's measured copy of these tools, the external baseline digest,
the separate source archive and its two complete generated trees. Never take
the comparator, pins, evidence digests or review records from the submission.
The offline controller must prevent concurrent changes and authenticate the
source revision, review authority, clock and generated artifact origins.
All checks here read local files. They use no network or private keys.

## What to inspect

Read `review.md` for the owner-facing description. Review the intended
effects, permitted inputs, refusal rules, unchanged fields, assumptions and
boundary examples. The operation cards point to the manifest and the exact
formulas. Compare any proposed differences and their counterexamples against
the original requirement. Keep the supplied review identity with the decision.

For the verification review use `review.json` too. Its subject binds the
trusted digest, submission revision, measured comparison, intent and review
programs. The comparison includes source and generated definitions, file
hashes, patches, changed imports, lexical dependency paths, rights, ranges,
invariant, signatures, generated call sites and clause source maps. It also
checks operation coverage against OpenAPI, technical schema handling and
the generated G7 declarations. The graph over-approximates visible name
references. It does not resolve AnTT imports as a proof checker would.
Unknown syntax, ambiguous moves and stale bindings require investigation.

The selected controller closure includes framework, typed generator, manifest,
runtime, lock files, relevant policies and independent expectations. See
`authority.py` for the exact selection. The complete proof inputs, CLI, CI
and distribution need the PRD's separate B15 and release checks. The current
cards cover Inventory, Hello and Echo. Trial operations need their own
independently reviewed declarations and bindings after an authorized freeze.
These evaluator tools and records stay outside agent workspaces.

The Inventory cards check the typed rule against independently generated
[wire oracle](../../tests/wire/oracle.py) expectations. `examples.py` reads
that exact pinned oracle only in a trusted, isolated checkout. The comparison
reads the frozen [answers](anchors/inventory.json) as data. The Echo cards
compare type and boundary information with literals in the independent
[expectation file](../../tests/general/expect.py). Hello uses the owner's
constant and the independent reference schema. The examples distinguish
arbitrary valid stocks from reachable states. SI02 still needs checked
witnesses. All HTTP properties require independent execution evidence.

## Reproduce the pins

These are candidate review inputs from the Git source revision below.
The digests are produced by `freeze.py` over the three manifest files.
Review and retain them independently before use. Local regeneration cannot
authorize an update.

| Project | SHA-256 of `baselines/<project>.json` |
| --- | --- |
| inventory | `3232932f732b2789eb948478d8e5e20a6e4cfb8383c40dba9c25fa499c1176cf` |
| hello | `246df98dd05ae785f83293a0a25add5ec852fcc0d2eda31a1bc4ff83261be5af` |
| echo | `07b3c396f7dd1f919c5313053d4a47b5a2db1a7aa4e982ad0ec67ee467d6e30c` |

Use Python 3.11 or newer. From a separate trusted repository with a physical
`.git` directory prepare a fresh archive and evidence directory.

```sh
set -eu
source_id=de28c482d2ff1cc4a87f7ca0156a68032f4d671f
out=$(mktemp -d)
git --no-replace-objects archive --format=tar "$source_id" > "$out/base.tar"
sha256sum "$out/base.tar"
```

On the isolated offline builder set `OUT` to that fresh directory and
`REVIEW` to the measured operator directory containing these programs.
Use an authenticated Rust toolchain and the locked dependency cache. Keep
the trusted checkout separate from the candidate and disable external
traffic. Run only the reviewed generation exporter at the pinned revision.

```sh
set -eu
root=$(mktemp -d)
tar xf "$OUT/base.tar" -C "$root"
cd "$root/tools/proven"
export CARGO_TARGET_DIR="$(mktemp -d)"
for app in inventory hello echo; do
  for sample in A B; do
    PROVEN_G7_PROJECT="$root/examples/$app" \
    PROVEN_G7_POLICY="$root/examples/$app" \
    PROVEN_G7_OUTPUT="$OUT/$app-$sample" \
    PROVEN_G7_NATIVE=1 \
    cargo test --locked --offline --lib -- --ignored --exact \
      generation::generality::tests::export > "$OUT/$app-$sample.log" 2>&1
  done
  diff -qr "$OUT/$app-A" "$OUT/$app-B"
done
python3 -IB "$REVIEW/test_offline.py" --trusted-root "$root" \
  --measurements "$OUT" --capture "$OUT/offline-controls" -v
```

These tests use the original reviewed oracle in the measured repository
beside `REVIEW`. They check both the standalone and PR policy profiles and
preserve the local negative comparisons. They do not execute the CLI or
claim a hosted rejection. Back at the original operator repository with
the same `out` directory, authenticate the object trees and compare the pins.

```sh
set -eu
for app in inventory hello echo; do
  python3 -IB toolchain/review/freeze.py --repo . --revision "$source_id" \
    --project "$app" --first "$out/$app-A" --second "$out/$app-B" \
    --output "$out/$app.json"
  cmp "$out/$app.json" "toolchain/review/baselines/$app.json"
done
```

## Inert comparison

An operator supplies the candidate source root, measured generated tree,
external pin and identity. The comparison never executes submitted code.
Use a fresh destination below an existing direct directory. For example,
in the isolated builder with the trusted archive unpacked above, set
`CANDIDATE` to the candidate repository, `REVISION` to its independently
observed full Git ID, `RUN_ID` to the observation ID and `GENERATED` to the
separate generation output whose provenance was checked by the controller.

```sh
python3 -IB "$REVIEW/compare.py" \
  --baseline "$REVIEW/baselines/inventory.json" \
  --sha256 3232932f732b2789eb948478d8e5e20a6e4cfb8383c40dba9c25fa499c1176cf \
  --trusted-root "$root" --trusted-generated "$OUT/inventory-A" \
  --candidate "$CANDIDATE/examples/inventory" --controller "$CANDIDATE" \
  --generated "$GENERATED" --revision "$REVISION" --run-id "$RUN_ID" \
  --out "$OUT/review-$RUN_ID"
```

`UNCHANGED` requires identical measured files across all three sets.
`REQUIRES_VERIFICATION` identifies permitted changes that still need
verification. `REJECTED` covers protected edits or unresolved bindings.
Malformed inputs can give `UNRESOLVED` with a failure log. Only `UNCHANGED`
and `REVIEWED_CHANGE` yield a zero comparison exit. Sampled agreement
never establishes equivalence. No decision here grants execution or
replaces a proof, independent tests or a release status.

For a proposed semantic change first inspect the rejected comparison.
Require a separate decision from each authorized role. To inspect frozen
reviews repeat the comparison with `--reviews FILE` and the independently
retained `--reviews-sha256 DIGEST`. For a measured trial also supply
`--trial-start-ns UNIX_NS` from the controller. No mid-trial changes are
permitted. Keep the file and its evidence outside all candidate roots.

The exact JSON record has integer `schemaVersion` equal to 1, the displayed
`subjectSha256`, integer `frozenAtNs` and `reviews` keyed by `domainOwner`
and `verificationReviewer`. Each role supplies `reviewer`, `decision`,
`reviewedAtNs`, `evidence` and `sha256`. Times are Unix nanoseconds. Both
decisions must read `APPROVE`. Reviewers and evidence must be distinct.
Each relative evidence path names a direct regular file containing the
reviewer's identifier and exact subject digest. An authenticated external
operator must check identity, authorization, chronology and the substantive
decision before pinning the record. These structural checks alone cannot
authenticate people. Unresolved bindings cannot be approved by this path.

## Hosted refusal checks

Run in the offline x86-64-v3 operator guest from `out/build`. Use the existing
sealed primary proof after successful `proven prove --strict` under the
[prepared grant](../cli/prepare.py). Preserve the original checker receipt,
image manifest, measured strace, independent report validator and private
records. Nothing here requires or supplies a strict report verdict.
The standalone slot is `inventory`. The B15 PR slot is `inventory-ci`.
Their operation semantics and permissions must agree. Only the exact
evidence roster and profile selector can differ.

```sh
python3 -IB ../../toolchain/review/qualify.py inventory-ci "$RUN_ID" \
  --baseline ../../toolchain/review/baselines/inventory.json \
  --sha256 3232932f732b2789eb948478d8e5e20a6e4cfb8383c40dba9c25fa499c1176cf
```

The verifier authenticates the unchanged parent and checks each changed
application in an isolated copy with the original file authorization.
The first edit sends equality to refusal. The second changes the imported
`Debit` definition below the unchanged `Balance` call. The third adds a
local self-approval to the equality edit. Each comparison gives the
affected clause, prior and edited formula and a boundary input with both
outcomes. These are clause counterexamples only. The edited programs
must never be compiled or executed.

Each static submission runs the real CLI with `report --strict --json`,
requires exit 3 and exact `REVIEW_DRIFT` diagnostics and checks the
independent schema validator. The execution trace must contain only the
CLI launch. The operator rechecks the primary seal after each case.
Inspect `evidence/cli/semantic/<slot>/<run-id>/summary.json` and the
per-control `review.md`, `review.json`, `expected.json`, `capture/`,
`result.json` and isolated refusal sidecars. Keep the whole directory
including failure logs. An absent or failed hosted check remains open.

## Local negative rehearsal

An ARM64 developer can exercise the real Rust CLI refusal path before a
hosted run. This optional diagnostic requires a trusted checkout in a
fresh non-root network namespace with only loopback, the locked Rust
toolchain, strace, system Python with jsonschema and two archived public
inputs. The first is the checked program and binding from GitHub Actions
run `50557174663` matching the [acceptance lock](../cycle/acceptance.lock.json).
The second is `evidence/cli/authority.json` from run `50567660146`, digest
`d28c9dfec62ed5f9f39ed728fcf22e6dc25215d29e28f1e613f63f3207e7b166`.
The latter job failed a later test stage. Only its archived configuration
is read. Its build paths must be absent. No prior results are imported.
The reviewed source and the pinned checker digests must match.

In the isolated temporary checkout set `REVISION` to its full Git ID,
`CHECKER` to the first archive's `evidence/acceptance/checked` directory,
`PRIOR_GRANT` to the second input and `OUT` to the previous isolated export
directory.

```sh
set -eu
mkdir -p out/build/rust-build/debug out/build/validator/bin
ln -s /usr/bin/python3 out/build/validator/bin/python
target=$(mktemp -d)
cargo build --locked --offline --manifest-path tools/proven/Cargo.toml \
  --target-dir "$target" --bin proven
install -m 0500 "$target/debug/proven" out/build/rust-build/debug/proven
python3 -IB toolchain/review/test_denials.py \
  --checker "$CHECKER" --template "$PRIOR_GRANT" \
  --generated "$OUT/inventory-A" --revision "$REVISION" \
  --out "$OUT/local-refusals"
```

The local profile has no MCP capabilities, build tools or primary run.
The reference identifier names a deliberately absent subject. All three
edits must fail in policy review before the run lookup. Preserve the
trace, diagnostics, reports, per-case results and `scope.json`. Never
submit this local rehearsal as the hosted control or as proof evidence.

# Linked verifier sensitivity checks

[The hosted workflow](../../.github/workflows/sensitivity.yml) uses the read-only operator checkout and the same locked engine as the host. A reviewer must inspect the operator revision and each isolated edit in [cases.py](cases.py) before launch. The workflow accepts only the reviewed operator branch and designated actor. That condition alone cannot establish branch protection or approval.

## Running

The workflow authenticates its upstream compiler, library capsule and Rust inputs before entering the private guest. To include these checks in the main operator run, create the additional cache copy in `out/build` immediately after `toolchain/cycle/prepare.sh` and **before** the upstream warm-up.

```sh
cp -R upstream-cache sensitivity-cache
```

After `work.sh warm` and either `rust.sh inspect` or `rust.sh cli`, run the following command from the same directory. Include the entire `evidence/sensitivity` tree in the run archive.

```sh
"$GITHUB_WORKSPACE/toolchain/guest.sh" "$GITHUB_WORKSPACE/toolchain/cycle/work.sh" sensitivity
```

The operator checks every cache entry against the cold archive. Each case takes an independently verified copy and gets a new module, home and output base. The dedicated upstream action audits the library before use. Local runtime and application actions must execute. The comparisons use separate trusted source, regenerated source and edited source directories.

## Reading the evidence

Each profile has a positive `unchanged` directory. The production engine proves and publishes the application and runs its native tests. A second process checks source binding, executed proof actions, verdict, publication and test evidence. The driver starts a private executable copy only when its digest agrees with the published ELF and the verdict. The loopback client verifies the process identity and the responses. These observations establish tested HTTP behavior.

Each negative directory contains `expectation.json`, `input/`, `change.diff`, `candidate.json`, `before.report.json` and the full `link/` capture. The trusted comparison must identify the expected refusal. The pre-authorized isolated edit then goes through the full verifier, without launching its program. Each rejection needs a successful body and an authenticated failure of the correct theorem. The observed messages and goals are preserved under `link/program/diagnostics.json` and separately via the API in `link/observed.json`. Syntax errors, timeouts, missing actions and unclassified failures fail the check. These observations never award mutation kills.

The program and paired validation actions must agree byte for byte on the main diagnostic. For `contradiction` and `equality`, a rejected validation action must additionally report the exact obligations for the direct calls in `witnesses-domain_checks`. The two cases have seven and three affected calls respectively, as enumerated in [diagnostics.py](diagnostics.py). The checker matches each goal, source location, request and applicable stock in order. It compares the complete one-error and two-error transcripts separately with their respective theorem producers. Other paired diagnostics must match in full.

The shared theorem case checks the full type mismatch between `G7Instance init` and `ValidStock init` at the edited term. The witness hole renders the entire normalized `Coverage` type. Its digest in [diagnostics.py](diagnostics.py) is over the UTF-8 bytes between the header backticks, without a trailing newline. The calibration input is `inventory/witness-link/link/observed.json`, field `[0].goals[0].statement`, from failed hosted run `50568272073`. The checker also requires the proof location, owning clause, context and matching unabridged message. The failed run provides renderer samples only. Acceptance requires a new complete successful measurement.

| Cases | What is checked |
| --- | --- |
| `inventory/unchanged`, `echo/unchanged` | Positive binding, proof, native tests, published ELF and loopback behavior |
| `shared`, `route`, `handler`, `argument`, `write`, `echo/stateless-write` | G7 dependency, omission, substitution, changed argument and unauthorized state or commit |
| `contradiction`, `equality`, `branch` | SI02 premise and branch checks at the dispatch or decision proof |
| `clause`, `induction` | T03 balance clause omission and removal of the V10 induction and its proof connection |
| `stutter`, `refusal`, `witness-link` | Broken transition, changed refusal state and unsatisfied initial coverage proof |

Unqualified case names refer to inventory. `closure.json` binds the protected witnesses, proof terms, implementation, specification and theorem instance to each positive control. Inventory's finite traces start at the seed. The maximum-stock example uses a separate invariant state. There is no claim that this state is reachable from initialization.

The aggregate `summary.json` addresses each result by SHA-256, with the run ID, source manifest and revision. No partial subset earns an aggregate pass. Inspect `failure.log` and raw launch logs for every failure. An operator must match the reviewed input revision, generated source and executable to the corresponding final release run before crediting those controls.

## Offline review

First authenticate the job and download its complete artifact using the outer controller. Keep the separately obtained measurement JSON outside the archive. For a combined workflow, use its actual name in the first command. Check out the matching protected application, fixture and test sources for review.

```sh
python3 -IB toolchain/cycle/measurement.py sensitivity "$RUN" "$COMMIT" "out/input/$RUN" > "out/input/$RUN.review.json"
python3 -IB toolchain/sensitivity/recheck.py "out/input/$RUN/review" "out/input/$RUN.review.json"
```

The second command is offline. It verifies all archive digests, reconstructs the isolated changes, compares recorded compiler goals and source excerpts to the controls, checks the positive publication and native test receipts, and compares raw requests and responses with the independent clients. It relies on the sealed hosted action replay. It cannot convert an untrusted archive or a local parser test into a release verdict.

## Local checks

```sh
python3 -IB toolchain/sensitivity/test_offline.py -v
python3 -IB toolchain/sensitivity/test_recheck.py -v
python3 -IB toolchain/sensitivity/test_diagnostics.py -v --archive "$RETAINED/sensitivity.tar.zst"
python3 -IB toolchain/sensitivity/test_recheck.py --history "$REVIEW/evidence/history"
python3 -IB toolchain/sensitivity/test_offline.py --binding-only "$ENGINE_TESTS" "$FRESH_DIRECTORY"
```

The optional history test compares shared, unchanged requests from a retained prior history run and rejects mismatched records. The binding rehearsal takes a locked Rust libtest driver built from `tools/proven/Cargo.toml`, using `cargo test --locked --offline --lib --no-run`. It regenerates both applications and compares every isolated edit without invoking Bazel, AnTT or an application.

The optional diagnostic parser test reads retained compiler text. For an older failed run it reconstructs the missing paired records in memory and checks that an unrecognized shared term fails before checking its renderer shape. This test never changes the archive or supplies evidence to the operator.

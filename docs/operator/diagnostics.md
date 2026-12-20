# Attributing an isolated validation failure

The frozen R2 AI06-B submission failed the native test theorem in
[batch 3](https://github.com/hculap/Proven/actions/runs/50590595083/job/156103522503).
The worker logged a rejected build at exit 6. The underlying AnTT log has
three open goals with a value of 11 where the maximum is 10. Bazel also
ran the successful application theorem, verdict and publication under
`--keep_going`. A completed build, test result or mutation kill cannot be
inferred from those three sibling actions.

The Rust regression checks the actual action graph, inputs, execution
log, BEP cause and native compiler output. To reproduce it after collecting
the authenticated R2 batch, use the commands below at the repository root.
The file digest is from the independently authenticated primary worker.
Only the fixture's input files may be read. Never run the submission.

```sh
set -eu
tarball=out/input/study/assess-r2/batch3/results/AI06-B/primary/download/assessment.tar.zst
echo "eb113d5bcbbdf6bca5997062bd6a3016c8ea34444f9c793a42f204e45c89c6d9  $tarball" | sha256sum -c -
root=state/guest/credits-api/out/p-b83e1863c3353172113c596c86c54461
folder=out/input/study/ai06-validation
mkdir -p "$folder"
tar --zstd -C "$folder" -xf "$tarball" --no-same-owner --wildcards \
    "$root/build/link/*" "$root/generated/*" checksums.txt
cargo test --manifest-path tools/proven/Cargo.toml --locked --offline \
    --lib validation_only_capture -- --ignored
```

The diagnostic rule is restricted to the ordinary failed-program reader.
It requires a sole failed validation action, complete successful sibling
execution, byte-identical verdict and published output in the spawns, and
matching proof errors and source spans. The product cannot be used from
the failed build. The separate mutator still requires the specified
failed main action and a matching witness. No assessment is rescored.

## Replaying a Bazel test receipt

A Bazel 9.3.1 test summary reports the strategy start plus the locally
measured process duration. Its last stop time can precede process startup
if scheduling takes longer than the process. See the [strategy
start](https://github.com/bazelbuild/bazel/blob/9.3.1/src/main/java/com/google/devtools/build/lib/exec/StandaloneTestStrategy.java#L324-L335),
[wall time](https://github.com/bazelbuild/bazel/blob/9.3.1/src/main/java/com/google/devtools/build/lib/exec/StandaloneTestStrategy.java#L723-L740),
[aggregation](https://github.com/bazelbuild/bazel/blob/9.3.1/src/main/java/com/google/devtools/build/lib/runtime/TestResultAggregator.java#L246),
[summary](https://github.com/bazelbuild/bazel/blob/9.3.1/src/main/java/com/google/devtools/build/lib/runtime/TestSummary.java#L271-L275)
and [event encoding](https://github.com/bazelbuild/bazel/blob/9.3.1/src/main/java/com/google/devtools/build/lib/analysis/test/TestAttempt.java#L254-L261).

In [R4 AI01-A](https://github.com/hculap/Proven/actions/runs/50602572446),
the readiness test began at 08:45:20.846 UTC, ran for 21 ms and reported a
summary end at .867, while the actual process began at .881. The verifier
checks the UTC and epoch fields against one another, both encodings of
each duration, the wall metric, spawn order and invocation bounds.

[R4 AI05-B](https://github.com/hculap/Proven/actions/runs/50604484407/job/156146681316)
recorded one extra blank INFO refresh after the complete progress chain
and before the [BEP receipt](https://github.com/bazelbuild/bazel/blob/9.3.1/src/main/java/com/google/devtools/build/lib/buildeventservice/BuildEventServiceModule.java#L665-L678).
The reader permits exactly one there if the final stderr line from the
linked events was the same blank refresh. It checks stdout independently.
Any changed program bytes, warnings at that boundary, extra lines or
broken links fail the comparison. Replaying the captures with a later
reader leaves both original R4 failures intact.

Run the fixture and tamper checks from tools/proven with
`cargo test --locked --offline --lib action::linked::events::timing`.

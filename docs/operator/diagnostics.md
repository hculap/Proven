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

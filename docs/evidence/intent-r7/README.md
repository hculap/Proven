# R7 application observations

The [reviewed operation intent](../../reviews/intent-v1.md) applies to source `7401ad6ebaa7fc51324fbec66a004ba59309ebcb`. These are execution records. They do not prove the wire behavior. Protected command evidence, signed install observations and the independent trials have their own run identities.

* [M3](https://github.com/hculap/Proven/actions/runs/50646451880) has [103 generation cases](generation.json), [three OpenAPI operations](schema.json) and [2,986 raw exchanges](wire.json). All four document digests agree. The 11 executed Rattle actions include verdict and publish. Both output files, the test subject and the production wire subject share SHA-256 `315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d`. The 30 actions for the two test suites are recorded separately. Two additional wire subjects collect counters and generate send pressure. Each has a separate digest.
* [Samples](https://github.com/hculap/Proven/actions/runs/50646451865) provides the Hello and Echo binaries. The [Hello worker](https://github.com/hculap/Proven/actions/runs/50647723404) at `3d1912452c500d0f9b1899613617c042e1bccb65` downloaded the original Hello ELF `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc` and recorded [nine cases](hello-observations.json). The Echo worker covered 218 vectors and two schema reads.
* [History](https://github.com/hculap/Proven/actions/runs/50646451853) checked separate predecessor states for Inventory and Echo. [Ordered path captures](https://github.com/hculap/Proven/actions/runs/50646451889) produced [31 responses and a rejected caller substitution](pathorder-observations.json). The [member names comparison](../membernames/README.md) includes the approved field interpretation.

## Verify the archives

Use a reviewed full Git checkout with access to the run artifacts. Start from the revision containing these observations. The command materializes a separate tree for the subject.

```sh
set -eu
d=$(mktemp -d)
review=$PWD/docs/evidence/intent-r7
src=7401ad6ebaa7fc51324fbec66a004ba59309ebcb
git worktree add --quiet --detach "$d/source" "$src"
(
  cd "$d/source"
  observe_worker() {
    python3 -IB toolchain/cycle/measurement.py "$1" "$2" "$src" "$d/$1" >"$d/$1.json"
    cmp "$review/$1.json" "$d/$1.json"
  }
  observe_worker m3 50646451880
  observe_worker samples 50646451865
  observe_worker history 50646451853
  cd "$d/m3/review/evidence/m3"
  sha256sum --strict -c "$review/m3.sha256"
  for file in generation.json wire.json schema.json
  do
    cmp "$file" "$review/$file"
  done
)
(
  cd "$d/source"
  python3 -IBS toolchain/pathorder/recheck.py fetch 50646451889 "$src" "$d/order" >"$d/path.summary"
  cmp "$d/order/measurement.json" "$review/pathorder.json"
  python3 -IBS toolchain/pathorder/recheck.py offline "$d/order" 8788d3e30203b5efa3d640f002f0aa3e411da83174d1edb744d3466392f7de39 >"$d/path.offline"
  cmp "$d/path.offline" "$review/pathorder-observations.json"
)
python3 -IBS toolchain/review/hello_observations.py --release r7 "$d/hello"
cmp "$d/hello/authenticated.json" "$review/hello.json"
```

See the [independent technical review](REVIEW.md) and [operation map](input-output.json) for the application claims, examples, witnesses, program and test bindings, failure controls and retained historical differences. The signed SDK file comparison and protected Inventory qualification have separate evidence scopes.

The [supplemental Hello review](INSTALLED.md) and [input and output mapping](installed.json) link both signed installations, including their original observer refusals, proof-hole rejections and the corrected qualification. [Voting](../voting-r7/INTENT.md) and [the protected Inventory qualification](../qualification-r7/README.md) carry separate application evidence.

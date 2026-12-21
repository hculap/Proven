# R8 application observations

[Independent review](REVIEW.md) and its [operation map](input-output.json) cover Inventory, Echo and Hello at `7dde37421827058d57ae24aa291c838d573a4dab` using the [reviewed operation intent](../../reviews/intent-v1.md). The [supplement](SENSITIVITY.md) checks the isolated negative controls. The generated inputs and native programs have separate evidence from the HTTP tests. Bytes, framing, decoding and transport remain test claims.

* [Inventory](m3.json) completed [103 generation cases](generation.json), [three documented operations](schema.json), and [T04–T09](wire.json) without omitted groups. The worker's ELF and verdict payload both hash to `315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d`.
* [Hello and Echo](samples.json), [the history tests](history.json) and the [supplementary Hello exchanges](hello-observations.json) have separate capture identities. The latter [worker](hello.json) ran at `b94480e6dd04a34b7237db77bba9234e9e7eb412` with the original frozen corpus.
* [Path order](pathorder-observations.json) checked 31 exchanges and rejected the swapped binding at the theorem. [Member names](membernames-observations.json) records 29 exchanges under the [approved interpretation](../../reviews/r7-member-names.md).
* Installed SDK runs, privileged CI and the agent experiments have separate acceptance criteria. These observations confer no release authority.

## Recheck

Use a complete reviewed checkout with GitHub artifact access. Keep the newly created inspection directory for the raw evidence.

```sh
set -eu
d=$(mktemp -d)
review=$PWD/docs/evidence/intent-r8
src=7dde37421827058d57ae24aa291c838d573a4dab
git worktree add --quiet --detach "$d/source" "$src"
(
  cd "$d/source"
  observe_worker() {
    python3 -IB toolchain/cycle/measurement.py "$1" "$2" "$src" "$d/$1" >"$d/$1.json"
    cmp "$review/$1.json" "$d/$1.json"
  }
  observe_worker m3 50761926433
  observe_worker samples 50761926584
  observe_worker history 50761926618
  cd "$d/m3/review/evidence/m3"
  sha256sum --strict -c "$review/m3.sha256"
  for file in generation.json wire.json schema.json
  do
    cmp "$file" "$review/$file"
  done
)
(
  cd "$d/source"
  python3 -IBS toolchain/pathorder/recheck.py fetch 50761926393 "$src" "$d/order" >"$d/path.summary"
  cmp "$d/order/measurement.json" "$review/pathorder.json"
  python3 -IBS toolchain/pathorder/recheck.py offline "$d/order" 4332b3ecf365481320933ede676228fd85719aec46fd0815e76700b705d7dbaf >"$d/path.offline"
  cmp "$d/path.offline" "$review/pathorder-observations.json"
  python3 -IBS toolchain/membernames/recheck.py fetch 50761926464 "$src" "$d/names" >"$d/member.summary"
  cmp "$d/names/measurement.json" "$review/membernames.json"
  python3 -IBS toolchain/membernames/recheck.py offline "$d/names" efc3b55cd0f59eac90f19c1110063ebd05e3fc3d66a978f7b2a29f2148c34007 >"$d/names.offline"
  cmp "$d/names.offline" "$review/membernames-observations.json"
)
python3 -IBS toolchain/review/hello_observations.py --release r8 "$d/hello"
cmp "$d/hello/authenticated.json" "$review/hello.json"
```

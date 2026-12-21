# R9 native application observations

The [independent review](REVIEW.md) and [mapping](review.json) cover Inventory, Hello and Echo at [eb28db1](https://github.com/hculap/Proven/commit/eb28db19e760a4a5729c2cd87b154959b521aa1c). The [approved intent](../../reviews/intent-v1.md) and [member names decision](../../reviews/r7-member-names.md) predate the measurements.

[Generation](generation.json) covers the 103 T02 cases. [Schema](schema.json) reports the three documented application operations. The exact [M3](m3.json) program and verdict payload share SHA-256 `315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d`. [HTTP observations](wire.json) cover all T04–T09 groups on the native server. These are test claims. The observer separately reconstructed the requests, decisions and resulting inventory, including the 1,000-request sequence, conflicting reservations and restart.

[Examples](samples.json), [added operations](history.json), [Hello exchanges](hello-observations.json), [path order](pathorder-observations.json) and [object keys](membernames-observations.json) have separate capture identities. [Sensitivity](sensitivity.json) covers 14 deliberate edits and two unchanged controls. The review does not give credit for the inventory mutation campaign, independent application trials or release.

## Recheck

Use a complete reviewed checkout with GitHub artifact access. Keep the newly created inspection directory for the raw evidence.

```sh
set -eu
d=$(mktemp -d)
review=$PWD/docs/evidence/intent-r9
src=eb28db19e760a4a5729c2cd87b154959b521aa1c
git worktree add --quiet --detach "$d/source" "$src"
(
  cd "$d/source"
  observe_worker() {
    python3 -IB toolchain/cycle/measurement.py "$1" "$2" "$src" "$d/$1" >"$d/$1.json"
    cmp "$review/$1.json" "$d/$1.json"
  }
  observe_worker m3 50800249794
  observe_worker samples 50800249767
  observe_worker history 50800249698
  observe_worker sensitivity 50800249793
  cd "$d/m3/review/evidence/m3"
  sha256sum --strict -c "$review/m3.sha256"
  for file in generation.json wire.json schema.json
  do
    cmp "$file" "$review/$file"
  done
)
(
  cd "$d/source"
  python3 -IBS toolchain/pathorder/recheck.py fetch 50800249838 "$src" "$d/order" >"$d/path.summary"
  cmp "$d/order/measurement.json" "$review/pathorder.json"
  python3 -IBS toolchain/pathorder/recheck.py offline "$d/order" ef53846310c2a0c9c8bf86762d80d4906f001e66c8e7d81ab8df8a03371e8a32 >"$d/path.offline"
  cmp "$d/path.offline" "$review/pathorder-observations.json"
  python3 -IBS toolchain/membernames/recheck.py fetch 50800249768 "$src" "$d/names" >"$d/member.summary"
  cmp "$d/names/measurement.json" "$review/membernames.json"
  python3 -IBS toolchain/membernames/recheck.py offline "$d/names" 7137931e0744dd82a31d482b400a9b879ab58d0db6ab086ff970566f639622bb >"$d/names.offline"
  cmp "$d/names.offline" "$review/membernames-observations.json"
)
python3 -IBS toolchain/review/hello_observations.py --release r9 "$d/hello"
cmp "$d/hello/authenticated.json" "$review/hello.json"
```

# Two positional captures

[Hosted run 50640784530](https://github.com/hculap/Proven/actions/runs/50640784530) at `9572905a53ed41d2fe0d36bbabeab9daa5fdd388` checked the isolated [pair application](../../../tests/pathorder/project/) on the native runner. This covers the correction in c50d74e. The [R6 finding](../../reviews/r6/general.md) concerned an approved route `/pairs/{z}/{a}`. Alphabetical iteration over the type map had reversed its capture slots.

The [operator](../../../toolchain/pathorder/) compared two clean generations. It checked the declaration, formal pattern, local rule, argument validators and actual compiled tests. Changing only `instance.json` to report `[a,z]` caused a theorem binding refusal for `pair`. The altered record never went to the compiler. See [measurements](measurement.json) and [observations](observations.json).

| Input or product | Evidence under `review/evidence/pathorder/` | SHA-256 or key |
| --- | --- | --- |
| Program theorem | `link/engine.json` → program products | `2a27d19fca47269f165bf50365ab69d98b8c9bea8f43af7674f5d24a6e96de4e` |
| Verdict action | `RattleVerdict` | `ef5f3783cf556a2bba8cdb6f5d2165022f343fd30c9d88cbe8a14f982ed666b9` |
| Publication action | `RattlePublish` | `145836061a942b2813811bcfb8b0146a0017a2897f0414b1aa66e17f415c5af3` |
| Verdict output, published ELF and live executable | `//app:pathorder` and process 5905 | `626d74225c97958bdbe68f387155279c7b941602863418af68629a6998933c68` |
| HTTP record | `wire/events.jsonl` | `453b6b08ffa3cfddff0ddfd9df470c322b840516b52a81e9830eb4209320c5c4` |

The independent toolchain review checked 186 archived entries, 2,423 tracked inputs, 11 noncached program spawns and the socket records. Its local log SHA-256 is `26418fb70715291ed6c5313faeded98855a1b24c852072e4357e6c638883818d`. All 31 responses matched. The observed status counts were eight 200 responses including the schema, sixteen 422, five 404 and two 405. The caller test also presents transposed typed arguments against unchanged path segments. AnTT covers the typed matching and local relation for valid state. Socket handling and JSON bytes remain tested.

## Reproduce the observation

Use a clean detached checkout of the recorded revision. The script replays evidence offline after fetching the public GitHub artifact. Never run programs from the archive.

~~~bash
set -euo pipefail
D=$(mktemp -d)
S=9572905a53ed41d2fe0d36bbabeab9daa5fdd388
test "$(git rev-parse HEAD)" = "$S"
python3 -IBS tests/pathorder/test_observe.py -v
python3 -IBS toolchain/pathorder/recheck.py fetch 50640784530 "$S" "$D/capture" >"$D/first"
python3 -IBS toolchain/pathorder/recheck.py offline "$D/capture" \
  c23726bafdbe3589017700cd43187d94d90da78cfab0fe9988b43f22a812b872 >"$D/replay"
cmp "$D/first" "$D/replay"
echo "49cae2d8a8d37b055603fdf081ae23c88ada8a920deb9ccbbbaa95a95faf66ff  $D/replay" | sha256sum --strict -c -
~~~

# Replaying the compiler and first program checks

These are the M0 and M1 observations used by the release reviewer. The [operator instructions](../../../toolchain/README.md) also cover a new build on supported hardware. The commands below reacquire original public workflow archives using GitHub CLI read access. They do not execute archive members. Preserve the downloaded evidence, including logs, under the fresh directory printed by the script. An expired or different artifact fails the replay.

## Evidence and limits

* [Independent compiler builds](https://github.com/hculap/Proven/actions/runs/50523829763) and [the measured repeat](https://github.com/hculap/Proven/actions/runs/50527820481) produced SHA-256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`. Compare [bootstrap.lock.json](bootstrap.lock.json) and the [production compiler lock](../../../toolchain/compiler.lock.json). Each has separate action records, input revisions and artifact identities.
* [M0 qualification](https://github.com/hculap/Proven/actions/runs/50549998132) selected native TCP. In `review/evidence` inspect `network-tests`, `network-probe/transcript.jsonl`, `proof` and the action records. The [classifier output](50549998132.classification.json) records rejection of `larger.maximum` for inputs 0 and 1, an INVALID syntax control, an ERROR on interruption and the positive runs. The [library lock](../../../toolchain/library.lock.json) binds the checked cache.
* [M1 caller](https://github.com/hculap/Proven/actions/runs/50554364778) checks the first state-changing program. Its [receipt](50554364778.review.json) fixes the compiler, archive and inputs. The [separate classification](50554364778.classification.json) binds the M-EXACT failure to V03 and the balance goal. The recorded stock (10, 4), ID 1, quantity 3 witness gives a left side of 13 against a right side of 10. The verifier also supplied stock (1, 0), ID 1, quantity 1. See the [technical review](../../reviews/inventory-proof.md). The full service has separate verdict, publication and mutation requirements.

The [resource record](resources.json) supplies the following release timing fields.

| Field | Observation | Scope |
| --- | ---: | --- |
| `bootstrapMs` | 13,022,460 ms | Run 50527820481. First measured command start to final command end across hosted UTC clocks. Includes handoffs and interstage waits. Excludes initial queue, checkout, earlier downloads and later archive upload. |
| `bootstrapStageSumMs` | 17,698,150 ms | Same run. Sum of eight worker elapsed times, with four MIR workers running concurrently. |
| `recheckMs` | 5,828 ms | Run 50554364778. Second `//app:inventory.dev -- --only reserve` invocation. Development timing only. |

Run 50527820481 had a maximum sampled session RSS of 12,368,004 KiB at `mir2`. The maximum individual process RSS across stages was 7,649,104 KiB at `first`. Run 50554364778's warm recheck measured 751,468 KiB sampled session and 476,560 KiB process peak. The sampler waits up to 200 ms between samples. Polling adds time. It can miss short spikes and count a shared page more than once. Each stage has its own machine. The final application's own report supplies full proof timing and memory. Rounding is to the nearest millisecond after computing each interval.

## Commands

From the repository root in Bash with Python 3.12, Git, gh, GNU coreutils and zstd, on a machine that has read access to these Actions artifacts, run

~~~bash
set -euo pipefail
umask 077
D=$(mktemp -d)
echo "$D"
E=docs/evidence/foundation
python3 -IB toolchain/artifacts.py pin --workflow bootstrap 50523829763 \
  6fbf62a3390e12e91ed4008f8485859f0c3c2282 "$D/50523829763" >"$D/50523829763.lock.json"
cmp "$E/bootstrap.lock.json" "$D/50523829763.lock.json"
python3 -IB toolchain/artifacts.py pin --workflow repeat 50527820481 \
  211a39defa00af3acb7bec13e65511bb74940ab0 "$D/50527820481" >"$D/50527820481.lock.json"
cmp toolchain/compiler.lock.json "$D/50527820481.lock.json"
python3 -IB toolchain/m0/library.py capture 50549998132 \
  a8b3fe906099d090896d5edd7dcd878459be7d22 "$D/50549998132" >"$D/library.lock.json"
cmp toolchain/library.lock.json "$D/library.lock.json"
python3 -IB toolchain/m0/classify.py "$D/50549998132/review" >"$D/50549998132.classification.json"
cmp "$E/50549998132.classification.json" "$D/50549998132.classification.json"
python3 -IB toolchain/cycle/measurement.py m1 50554364778 \
  fde5d63ec13358d0ff4ce4d8be118d2374dbebdd "$D/50554364778" >"$D/50554364778.review.json"
cmp "$E/50554364778.review.json" "$D/50554364778.review.json"
python3 -IB toolchain/cycle/caller.py "$D/50554364778/review" >"$D/50554364778.classification.json"
cmp "$E/50554364778.classification.json" "$D/50554364778.classification.json"
python3 -IBS toolchain/observed_resources.py "$D" >"$D/resources.json"
cmp "$E/resources.json" "$D/resources.json"
python3 -IBS tests/evidence/observed_resources.py "$D" -v
~~~

Compare the full resource file. A successful timing calculation alone does not authenticate a replacement measurement. The checks include an edited positive RSS value which still parses as a number and fails equality with the reviewed bytes.

# Cost of the Hello witness

Engineering differential only. [Run 50914592451](https://github.com/hculap/Proven/actions/runs/50914592451),
job `157167686323` on `afc7290ab81d7adea6729aa025470ca03ac28946`, used the unchanged R9 compiler on one AMD EPYC 9V74 guest.
Archive `17487119946` has ZIP SHA-256 `8549d310f133150c3d6b28f3ce263a21bf8375d4b8d55b36cc503726ee9cda6e` and inner tar.zst SHA-256 `a62b9dfc7ae87b5c7969929424eb06b6fc0303141d451e6e6f9e9086a707b11b`.
The graph fingerprint for these commands is `3fdade149357e464d908db93d754a25876151be60fac1fb5a38a91bf6ac406e7`.

The Proven project agent suggested measuring the role of the generated
example. [The study](../../../toolchain/iteration/witness.py) alternated the
existing `#[cfg(test)]` module and `#[test]` function with an ordinary
module and `#[never_panics] pub fn` at fixed greeting. No other source edit
was permitted. All six observations in [witness.json](witness.json) include
five fresh application actions apiece. The table gives build duration
excluding graph retrieval, client work, startup and HTTP. Spawn durations
overlap and must not be added.

| Order | Build (ns) | Tests (ms) | Main theorem (ms) | Verdict (ms) | Theorem overlap (ms) |
|---|---:|---:|---:|---:|---:|
| Original 1 | 16363225997 | 4231 | 4212 | 7647 | 4212 |
| Ordinary 1 | 9421121024 | 89 | 2898 | 5575 | 89 |
| Original 2 | 11473018017 | 4337 | 4375 | 6072 | 4337 |
| Ordinary 2 | 10066711999 | 124 | 2920 | 6484 | 19 |
| Original 3 | 11451617388 | 4795 | 4717 | 5954 | 4717 |
| Ordinary 3 | 10221910730 | 92 | 2940 | 6536 | 0 |

Median build times were 11.473018017 and 10.066711999 seconds. The
ordinary variant reduced the tests theorem from 5,153,822 bytes to zero.
Each variant consistently produced its own 316,480-byte ELF. Compare
`original-1/products/hello` and `ordinary-1/products/hello` with `readelf -Wl`
and `cmp -l`. Of 20,756 differing byte positions, 582 were in the executable
segment (file offsets `[0xa000,0x43000)`). The ordinary variant changes
the role of the example and the executable. Even its fastest build alone
exceeds LAT01. The shipped generator retains the test.

## Replay

From the repository root, verify both archive hashes above and set `result`
to the absolute directory containing `findings.json` and `host.json` in the
extracted study. The reviewer used a separate read-only namespace. The
packaged script sources the same historical helpers from the recorded
commit. Its output and two independent reads of the local archive matched
SHA-256 `d1a1a0bcc0ad2e42e7ee4f31319c83b6ff6e8a873e11edc0c81d84e161788cfa`.

~~~sh
d=docs/evidence/iteration-loopback
bash "$d/review-witness/read.sh" "$result" > witness-replay.json
cmp "$d/witness.json" witness-replay.json
~~~

This run measures no acceptance window. It does not establish equivalence
of proofs between different source trees.

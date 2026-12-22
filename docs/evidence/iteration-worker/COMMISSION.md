# Unsigned auxiliary compiler commissioning

These records establish operator inputs and preserve engineering failures.
They carry no signed installation, reload, cache admission or proof credit.
The [original SDK and latency requirements](../../POC-ITERATION-SCOPE.md) still apply.

## Assembly only

[Run 50941516202](https://github.com/hculap/Proven/actions/runs/50941516202/job/157258506737)
at `f5b7af81a7ab0533084a7133f9ce3bca7c7f15d8` used the
[separate operator](../../../toolchain/worker/companion/assembly.py)
and [frozen inputs](../../../toolchain/worker/companion/proposal.json),
SHA-256 `4a60658ed1d538bec8b206d508a3174ca138ec7e0506d4e9baa18482df2115be`. Original inputs came from
[unsigned SDK 50927983319](https://github.com/hculap/Proven/actions/runs/50927983319),
[client 50934792607](https://github.com/hculap/Proven/actions/runs/50934792607)
and [engine 50929203742](https://github.com/hculap/Proven/actions/runs/50929203742).

| Retained file | SHA-256 |
| --- | --- |
| `worker-commission-1` ZIP, artifact 17499171685 | `bea8348fa01d3b033ee802d1e28da5cd55de0863dd3768fba1fe7ef97b4f720b` |
| `iteration.tar.zst` | `a213d89934ae3f7669857a70299809cc88f4019cc841c7b75c672ba2c439db1b` |
| `worker-kit-1` ZIP, artifact 17498252852 | `c9743c414ee3e6b89166b79820db0451b762b736748d446e5a90340aea9b78e7` |
| `kit.tar.zst` | `098da73ed08c18256bdfd8a10b316b35aa8cf7375d4326e33d3bb92d73aea856` |
| `kit/assembly.json` | `20847ff6625135758321809db51384ecf7986c642729467d1e9dc948bf0916e2` |
| `kit/sdk.lock.json` | `a54d82b612227640e6c4af7cb7af76a315e80d5da082836cc8de977bca83ce5a` |
| `kit/proven` | `612801b7c4f4fab21a44f47768b64428706283b2fd104839ad28ea9db4d3f2b6` |
| `kit/proven-prepare` | `e5696acc96ec1b1d0b8478ef37a3341550fead86dbdce713cecea86b84bbe704` |
| `kit/worker-components.json` | `80398f388e5a01335ac240a9ca26f133111e198bdd4585fa9083f6e43ef42bf1` |

The original binary stays at `lib/upstream/rattle/build/rattle` with digest
`f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`.
The two independently built static clients match at
`c5ab771a1c61393e8863e073ed43a2fd4f80b252519f911fd3db9b9ff4845fee`. The client in the mirror is their exact ELF.
The second Rattle engine SHA-256 is `c98f560f8c7029dd5d1f641c8505fe7cba04a125c14ee5702c1d6dfc38f44af8`.

On the retained archives at `r10/commission/50941516202`,
`sha256sum --strict --quiet -c iteration.sha256` and the separate
`kit/SHA256SUMS` check passed. All 4,408 tracked source digests in
`iteration/evidence/builder/proven.sha256` matched this commit. I compared
the original 101,084 entries and all 71,805 additions with each of the
172,889 entries in the new lock. The only modified existing lock entry
is the rebuilt operator. The CLI carries the new digest. The actions of
this run stop at SDK measurement. The next run must separately establish
worker execution.

## Reader controls

Run from the repository root with the archived M0 tar from
[50549998132](https://github.com/hculap/Proven/actions/runs/50549998132).
Its digest is checked against the pinned library lock before reading.

~~~sh
PROVEN_M0_MEASUREMENT="$PWD/out/input/50549998132/original/m0.tar.zst" \
  python3 -IBS toolchain/worker/companion/test_projection.py -v
~~~

Four controls passed in `r10/dispatch/commission/reader-tests-1.log`,
SHA-256 `b0a040148d0451512337dd35e794bbf42ec009320d8b9aa73600b55577be3329`.
Original cold execution and the separate [restore](https://github.com/hculap/Proven/actions/runs/50890217734)
gave the Rust ledger `f408e5de5430c898e86f0a3a9bddf01bd1a41598228252a38edf58126ae1b8aa`
and identical source and action fingerprints. `projection-7.log`
(`8a641a470f61b0596ed75cb1cc70f926cc2289a9632d82ae61f72704b531f64b`)
matched all 56 original action keys to the base cache with 7,897 objects.
It rejected a missing action. The small archive round trip is a test
fixture with no grant. A restored cache cannot establish a fresh execution.

## First cold launch stopped at the project registry

[Run 50944629783](https://github.com/hculap/Proven/actions/runs/50944629783)
at `e3832e230d8b395312e9020b5b48ec0fee65fccb` failed on `different fresh Hello`
in the observer. The verified archive root is `r10/commission/50944629783`.
`worker-commission.zip` has SHA-256 `06d8bee504414efbac6febef43e51ed83f314f388151046fd048a89e29c1ad31`
and `worker-kit.zip` has `f4e154b2f571eb410d09c116ad341a11ceace637ebcc6019c439a21702f8d67c`.
The inner files and all 4,418 source pins matched the commit. The resulting
CLI `6a281819e02b432278af1285bf6ab1c78a38314adffaa0e6612ddb88bcfca418`
and lock `2a19f826d70fb281201ca3f297581f01d4c66e3917f93ea4178f3d25256ccffd`
belong only to this failed attempt, under `worker-kit/kit`.

```sh
cd worker-commission
sha256sum --strict --quiet -c iteration.sha256
cd iteration/evidence
sha256sum result/new/stdout guest/stderr
jq '{result,exit,runId,snapshot}' result/new/stdout
jq '.revision,.cliSha256' controls/plan.json
jq '.identity.revision' original/build.json
```

The captured starter succeeded without a run, SHA-256 of stdout
`f9b2739423dcd866c1b541faa8bcc9d40cf3f16dfef3a22891af8d12be3eb07d`.
Recomputing the project snapshot from the measured template, all share files,
CLI and original revision `adc9bb22` reproduced `3535d61ad717284f7ca10367fc78c741cfefa526aa08ad7fb966fcca74bbb105`.
Substituting the current revision alone yielded `89fbd20d2b19f05dd3d4717ab3f5fae10f0b4f1ffc06fc696cf8887e307538f0`.
The original registry was copied intact while the SDK origin had been updated.
No Graph, Upstream, Program or cache authority was produced.

Change `9b1d573b` rebinds only the registry revision before sealing and checks
the entire original document and resulting entry independently in the replay.
The offline reproduction `r10/dispatch/commission/registry-replay1.log`,
SHA-256 `edcf4e17e0ebbae41b4981f818aac74266ae5e943b3ec3b5f953ffb156a0f369`,
matched the original registry, recomputed the expected replacement and refused
a changed input. The original source and its lock stay read-only.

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

## Second cold launch reached Upstream

[50947738219](https://github.com/hculap/Proven/actions/runs/50947738219)
at `9b1d573b31533c01e65c2e11461d0e7968464f0e` reproduced the revised
registry, 4,424 source hashes, and the complete generated application.
`worker-commission.zip` SHA-256 `3dd1b62bacf59f162b0ba4b56538e6942b7cfba556be5a330606ecbc84abc9e4`
and `worker-kit.zip` SHA-256 `bae6953866378e5e12482c777be859961bb5b182b1177ec9954a0b2a24c09bf2`
are under `r10/commission/50947738219` with the same replay procedure as above.
The CLI was `3a9eb117d1ff51ca741b02c6f72c774ffa688f7eeea6414e96f85c9c3335930a`,
lock `ec2f31b8151d3ae5e9db221a9c0cb63c8743f9d168ed12c58521827080830f84`.

The graph `3fdade149357e464d908db93d754a25876151be60fac1fb5a38a91bf6ac406e7`
completed. The compiler broker refused a sandbox link during Upstream
(`iteration/evidence/result/peer.stderr`, SHA-256
`5105c1abed976d5d9b5cbfbb11fde70cf9521ce59567fa4e35a09e3db390a0ac`).
The last progress line in `native/broker/requests/a27c565a-cb29-41b3-8b64-b41e0b9c57da/stderr`
reported checked Linux logic. The original error did not include the path.
No final library receipt exists.

`e0f536e9` checks both a direct link to the authoritative tree and
Bazel's expanded directory structure with exact per-file links. It compares
the complete producer and sandbox member sets and checks both sets of
directory identities across execution. The local Rust dispatch tests
(`r10/rust/reports/comp-trees-1.log`) passed seven cases and skipped the
environment-specific graph test. That test passed separately using
captured inputs in `comp-trees-2.log`. The independent inert fixture in
`r10/latency-fastpath/commission-review2/extended/shapes.txt`,
SHA-256 `4675f79edc889bd55d75eca1442884fc4aba3ccaaf47c310d5577a54b6f15ad8`,
checks the two full file-name sets from the historical logic trees.

## Separate restoration and generation checks

`56636639` contains the two-stage [restoration workflow](../../../.github/workflows/worker-restore.yml).
It requires a separate authorized pair of records for a successful cold run,
pins both original archives, checks the complete action cache and object
map and admits only disk hits under an independent controller. A missing
record halts staging. `r10/initial/comp-restore-3.log`,
SHA-256 `f4e27c5eab64be745cbf007ecb3430a38cddd82087b95f4d5da0f5bf0e91e50f`,
contains 88 passes and one environment-specific skip. The actual failed
50944629783 archive was refused as incomplete in
`r10/dispatch/commission/honest-incomplete1.log`. No cold result was synthesized.

`df4568c4` also verifies process generations and ticket ancestry through
refusal, repair, bounded retirement and shutdown. A new process must still
link to the last rejected trace. ARM tests from `tools/proven` used
`cargo test --locked --offline --all-targets`
(222 passed and 48 environment tests skipped, `r10/rust/reports/cont-all-1.log`,
SHA-256 `75c85350f4d46b00500817bd69ca1525f99ffee898cb8ae11e05c63cf4a8c817`)
and `cargo clippy --locked --offline --all-targets -- -D warnings`
(`cont-clippy-1.log`, SHA-256 `5e24207c9e5dd0e7ba62f28f88cd4ef05f4bf212eb6b696ee6dd6a08a8355b8b`).
A process transcript still requires the separate Bazel, AnTT and ELF checks.
## A separate Program consumer

The engineering-only path at `11698cb6` keeps the original Rattle pin and
library in place. A second library must have a reviewed cold execution
and a distinct, cold-equivalent disk-only restore. The measured plan,
client, engine, library, action index, restored products, compilation
graph and effective application inputs bind each Program. See
`tools/proven/src/engine/peer/companion/{graph,tests}.rs`,
`dispatch/frozen.rs` and `engine/iteration/replay.rs`. Ordinary
`LinkedProfile::pinned` still requires the pristine library.

Each eligible processwrapper sandbox starts with a symlink to its
measured producer. Only the contract and theorem inputs from the seven
reviewed upstream libraries can switch to the exact same bytes on the
read-only SDK mount. The server holds both producer and immutable
descriptors across invocations. It checks the original and active links
through held parents, records the transition and rechecks every mutable
input. No live Bazel output is replaced. No verdict is reusable. The
session chain joins each worker command to the actual Bazel execution log,
including the exact refusal and the next request's process generation.
The reviewer must also independently verify the live run.

The caller and the peer check the process roster at quiescent boundaries.
The inherited operator challenge uses a new UUID and includes the roster,
command count and linked receipt tip. A second review found a race between
the acknowledgement and the lifetime socket duplicate closing. At
`78166b66` the peer drops that handle before PID 1 can start the census.

All local checks below use the locked offline toolchain on Linux ARM64.
Paths below `r10` refer to the private measurement volume. The original
protocol fixture is independent of the actual compiler.

| Source and invocation | Observed result and raw log digest |
| --- | --- |
| `78166b66`, `cargo test --locked --offline --all-targets` | 233 passed, 48 environment-dependent ignored, zero failed. `rust/reports/companion-live2.log` `ba416c3172a1fd1a8166e4790b32f8336649514b3e1824556367c631c7855d2a` |
| `78166b66`, `cargo clippy --locked --offline --all-targets -- -D warnings` | Exit 0. `rust/reports/companion-clippy2.log` `47ecb7dd12478e12757cebde87c73c402fe9e724940ab395c7bed0f1b6dcbb5e` |
| `11698cb6`, retained `50890217734`, `cargo test --locked --offline --lib engine::iteration::tests::hosted -- --ignored --nocapture` | Passed. `rust/reports/companion-full1.log` `5499f02eb0cf857b411ff1c8edcd6d8f566fc415c1fd22aeb759fc393f534193` |
| Same snapshot, `cargo test --locked --offline --lib graph_bound_commands_on_actual_programs -- --ignored --nocapture` | Passed. `rust/reports/companion-graph1.log` `48865d1368ad82777c9f4debe36ba09059bce237619fa0749d900742d8349d45` |
| `c76227d4` [debug and release process lab](../../../tests/worker/lanes/README.md) | Each passed nine lifecycle controls, 41 negative controls and ten live witnesses each with 11 altered records. `dispatch/witness/public-1.log` `14fd6b3ee1b043b9080beb33fc3940bd62e12608ee7c719c9b0b0d6b175792b1` and `public-2.log` `50f31b3615fd500053f0ff3b3cccb65ff8af89e212bc82e0301862f0caf4f9da` |

The preliminary witness test refused the host's additional groups with
`unsafe task authority`. The successful tests ran with exactly the user's
primary group, as required by the real guest. No task authority check
changed. The retained replay predates the new scheduler. Only a fresh
hosted run can exercise those two together. No LAT or release credit.
## Runner loss after the graph correction

The [fourth run](https://github.com/hculap/Proven/actions/runs/50950108387/job/157287099024)
at `e0f536e9b81a74a71a1a4e9e5ee75c9c42c67877` finished packaging.
GitHub retained only `worker-kit-1`, artifact `17502052163`. Its ZIP
SHA-256 is `9f8a1d64a6cc583312f6f2a83a51ce63fcde8f39d230a0ff18bb597fc4c8ae28`
and the inner archive is `24eb5c9f47878c017875144d84675f7f447f0cb84803d29002ef042c22acae09`.
All five members passed `sha256sum --strict -c SHA256SUMS` in
`r10/commission/50950108387/worker-kit/kit`.

Step 9 began at 02:08:20 UTC. The job failed while that step was still
marked in progress. GitHub reported that the hosted runner lost
communication. The job logs API returned HTTP 404 twice and the workflow
log ZIP was empty. The private `annotations.json` SHA-256 is
`129ff5e45abbc25e2c2e2e9b72a16121daaf4ddb3c7bd661dbb9e564b3467c7f`.
There was no upstream execution evidence or reusable cache. Neither this
failure nor the earlier staging checks qualify a compiler or prove the
guest's failure mode.

The [bounded follow-up](https://github.com/hculap/Proven/actions/runs/50959062504)
uses `d9de71d114f8af11c0128d127b2857a9c814360f`. Step 9 now runs
`bash toolchain/worker/companion/cold-resources.sh`. The previous
`50947738219` capture's `before.json` recorded 10,588,487,680 SDK
page bytes on tmpfs. The wrapper allocates separate temporary swap for
the resident SDK on the disposable hosted VM, samples only aggregate
memory pressure and lowers the priority of the two unchanged assembly
and archive commands. It only runs on the enrolled GitHub job. This is
a test of resource pressure as one possible cause. All upstream roles,
proof and output checks remain mandatory.

## Two independent observations before Program

The tools at `e46309bd` are offline readers. The first selects
`d9de71d114f8af11c0128d127b2857a9c814360f` and checks the runner's
temporary swap calculation, job command, recorded counters and complete
Git source manifest. The second reconstructs both the cold and restored
campaigns and compares all inputs before it can emit an unsigned private
assessment. The [cold](../../../tests/worker/cold_replay/README.md)
and [restored](../../../tests/worker/restore_replay/README.md) procedures
specify the independent inputs. Their control runs on the ARM host were

| Command | Result | Private log under `r10/commission/independent` and SHA-256 |
| --- | --- | --- |
| `bash tests/worker/cold_replay/controls.sh "$COLD_50947738219" "$GIT_DIRECTORY" "$HELPER" "$NEW_SCRATCH"` | 3 current-source checks and 12 controls using the rejected campaign passed | `independent-controls-2.log` `a8946e6087a1342be0f4e12dabc0b6b6f069700d741acd32333589f144787587` |
| `bash tests/worker/restore_replay/controls.sh "$GIT_DIRECTORY" "$HELPER" "$NEW_SCRATCH"` | 14 controls passed | `restore-controls-1.log` `7017bb6331384198d6f2c71d764aad729d750e4f378d0850ddfc9d9613151536` |

At `ea397df4` the [Program observer](../../../toolchain/iteration/loopback/worker_review.py)
is behind a [separate assessment join](../../../toolchain/worker/companion/program.py).
The proposed selector is the exact hash of the library lock plus LF.
It must bind the two independent receipts, original projection, artifacts
and approved tool identities. The [workflow](../../../.github/workflows/worker-program.yml)
will only respond to that explicit selector. The observer never grants
release credit. At this revision there was no selector or approval.

The 15 test modules under `toolchain/iteration/loopback` and
`toolchain/worker/companion` ran with `python3 -IBS` in an offline
namespace. 112 tests passed and one needed the separate M0 fixture
(`initial/comp-program-3.log`
`a265dbf4d5199d114c242c95073b098f6d843e60ed5c0be470016f01d96a09df`).
With `PROVEN_M0_MEASUREMENT` set to the retained
`50549998132/original/m0.tar.zst`, all four tests in
`toolchain/worker/companion/test_projection.py -v` passed
(`dispatch/commission/reader-program-2.log`
`3b1b66fd521ac4e62baff570647c87a8925725d5ff2aef6e88556e4fcfb439d6`).

## One decode per independent Upstream audit

At `5b06dba9` each bounded replay checks the original log against
the authenticated bytes before and after the pass. It applies the
restored and invocation rules to every decoded row and consumes the
product map once, within the same borrowed command, graph and authority.
The oversized path retains the streaming readers. Broker checks and the
separate pre-Graph and post-Program audits remain mandatory.

The four paired ARM observations of the retained `50930557463`
ledger produced component medians of 1,133.383 ms for the previous path
and 408.078 ms for the paired path. The median of paired differences was
727.516 ms. These cover the compared decoder and original checks only.
See `latency-fastpath/host-residual/reports/summary.json`
(`98016f0622e808cfc7fe6becc1ea1290b27268ac12c9e771589b739bec2b337a`).
No x86 latency decision follows from this measurement.

| Command in `tools/proven` | Result | Log under `r10/rust/reports` and SHA-256 |
| --- | --- | --- |
| `cargo test --locked --offline --all-targets` | 233 passed, 48 environment-dependent ignored | `paired1.log` `9f98f0328a8a3ba20d83b1f53800e495c96468c05442f7fc287e658f26566368` |
| `cargo clippy --locked --offline --all-targets -- -D warnings` | Exit 0 | `paired-clippy1.log` `9d80ae79c8cae47b24adefbaf4a5843d5d8f4fb9ef26a24ce8a37afb81e9c8cc` |
| `cargo test --locked --offline --lib engine::iteration::tests::hosted -- --ignored --nocapture` | `50890217734` archived replay passed | `paired-full1.log` `1d696e0b1fa04b54d5e8744ff16607cfc0ff54f8d890858931c4717b852db5ba` |
| `cargo test --locked --offline --lib engine::upstream::tests:: -- --ignored --nocapture` | All 4 passed, including original cold and warm captures | `restore-md3.log` `3831421e98ab4b726ce153e7a29a4c7733ef5996c10945137ba81522e97d659a` |

## Executed library, rejected custody

[Run 50959062504](https://github.com/hculap/Proven/actions/runs/50959062504/job/157316804342)
at `d9de71d114f8af11c0128d127b2857a9c814360f` exited the guest successfully.
Step 9 then rejected `library/os/os.rts` as a symlink during product collection.
Step 10 was skipped. No library archive, authorization or release credit exists.

| Original | SHA-256 of GitHub ZIP | SHA-256 of inner tar.zst |
| --- | --- | --- |
| `worker-kit-1` 17505986826 | `e014f3d69ccca323eb2c836fd7b5e9b562ad48556c89ee681e7bcaf2f1eac96e` | `1f5b6daafb65a8a1984f7b0953b8857250238def7a2963bf459b237a9d04260f` |
| `worker-commission-1` 17507423256 | `8b0829f4a9b80305bcc732c88c6b1beb6a493faf2298fd7aac909fa3cc19cbe5` | `7f195ca9e8be02a855c8d1812f34cf679eb9f64490437213f4f2d0c0e7edcfa7` |

The authenticated `iteration.sha256` has SHA-256
`ee566bb5702edbea3145164435be275926b00c48112ca469541c2decb000be1f`.
The native inventory hashes to
`31d628036a4e4310d1daeac83886f6684cb2032a5f26ed0804310bb78d6afb39`.
Graph `e178f2b4-1bcf-4c7c-bb63-b19caacad974` precedes Upstream
`c0f11e7b-79f5-486b-ad31-ef3e0d1fc17c`.
The latter records 56 sandboxed spawns, including 51 compiler calls.
The original dispatch log hashes to
`59595d9738b4ffee3c297ee09ccc77fc296519757d8d957bf4b75ebfd77cc315`.

Replay with the original `commission_review.review` from the pinned
Git revision also rejected repeated directory identities. Across 51
different sandbox numbers, the journal contains 11 directory identities.
The prior request had returned a result on each of the 40 reassignments.
The old log cannot establish whether the acknowledgment and connection
shutdown had finished. See the separate diagnostic review
`r10/general-ticket/cold-review/refusal-50959062504/REVIEW.md`,
SHA-256 `0a1b5772333b74cc9fac15056123e7dcdba7a62e1536c54c1a851f4eb53ed1a5`.
The original output inventory omits the physical link targets.

At `f4141c99` the collector records the seven development links dictated by
`rattle/bazel/rules.bzl` lines 119–126 using `readlink`.
It checks each literal against the graph, owning configuration and
measured regular target. Broker handles stay live through shutdown.
Only disjoint use with distinct sandbox numbers is permitted.
The independent readers at `a2fda6c1` require physical links and a
complete dispatch chronology before trusting the library capture.

| Recheck | Result | Log under `r10/` and SHA-256 |
| --- | --- | --- |
| `cargo test --locked --offline --all-targets` | 238 passed, 48 environment-dependent ignored | `rust/reports/directories1.log` `bc708103769e2c43bde993dca563c907275576f8388cc11e305b55686e338735` |
| `cargo clippy --locked --offline --all-targets -- -D warnings` | Exit 0 | `rust/reports/directories-clippy1.log` `52b66728512075a9e8b903865def94330e8824f508495db6a0f4649370a9ace3` |
| Offline Python observer and companion suites | 114 passed, 1 separate archive fixture | `initial/comp-time2.log` `e7ea1583c8d7321d3fcb1629dc40ae9d29180857e027c061841fff2198c3d21b` |
| `bash tests/worker/cold_replay/controls.sh` per reader README | 6 current and 12 historical controls passed | `commission/independent/independent-controls-3.log` `12eb75ca6ec02a3791375d60a42fa47918755dd31cb2a4826a668ac84f8c97b7` |
| `bash tests/worker/restore_replay/controls.sh` per reader README | 15 passed | `commission/independent/restore-controls-2.log` `b93ce5a795c4337f1f91eea7248dd1255de4ed7e8e8e44f2e84acd308eb37a3d` |

## Producer freshness for the first application exercise

At `20fe554e`, the broker compares the held writable producers with
their immutable copies before the active binding and again after the
second input walk, including EOF on both sides. A timestamp collision
cannot authorize different content. Restore the original literal links
and verify their held identities before acknowledging the client.
Compare the same linked descriptors, credentials, parent permissions,
current session and sandbox root throughout. Effective group write
permissions are excluded. This does not certify identity of dormant
POSIX ACL entries. The raw archived application control covers the
existing replay path. The new path requires a Program guest.

The independent preparation package at
`r10/latency-fastpath/frozen-freshness/REVIEW.sha256` has SHA-256
`b1ac421f1f4a41f195f0422e64c78b9bf2ae31688ec6095579ad4fddb8acc3d6`.
See `reports/producer.md` and `reports/directories.md` for equal-stamp
producer edits and the moved-directory fixture.

| Recheck | ARM result | Log under `r10/` and SHA-256 |
| --- | --- | --- |
| `cargo test --locked --offline --all-targets` | 244 passed, 48 ignored | `rust/reports/fresh-producer1.log` `11d6b7732277c1db73faab18a318853640e7729e94edf74fbe16c95d4b1b8b11` |
| `cargo clippy --locked --offline --all-targets -- -D warnings` | Exit 0 | `rust/reports/fresh-producer-clippy1.log` `54832bd5a89cc97d71329d57db53844a99bdc1487ce7216475dc7da1e6175ab5` |
| `cargo test --locked --offline --lib engine::iteration::tests::hosted -- --ignored --nocapture` | Archived `50890217734` passed | `rust/reports/fresh-producer-full1.log` `9c6059ddbdfc9e7acc0e9f2b3f7df4c681d7db0b16e4caaa6ac731167e19cf06` |
| `python3 -IBS` on the 15 companion and observer modules at `39c7d68f` | 115 passed, 1 separate M0 fixture | `initial/comp-time4.log` `7a8613d2f6b046296d7ae977a32170c8313cbaf27d379cbcc63fdc8be1578aa5` |

At `39c7d68f`, Program audit also compares every live broker interval
with its own Bazel spawn. Start and duration are quantized independently
to milliseconds. Each discards at most 999,999 ns. When comparing
these wall clocks the upper bound is the logged sum plus 1,999,998 ns.
The independent
nanosecond order and disjointness rules are unchanged. The retained
cold exercise `50965199490` matched 51 pairs with maximum observed
closing offset +1,260,123 ns against the summed timestamps
(`dispatch/commission/raw-precheck6a.log`, SHA-256
`7324cc5ede55fad9507c2316c80f7cf1b7880ebe291950aed08a1853799c211b`).

## Matched library input for a separate restore-only guest

[Hosted cold step](https://github.com/hculap/Proven/actions/runs/50965199490/job/157337031814)
at `f4141c99d6da3134025b87488465a64ce53b9727` recorded 56 fresh actions.
The source manifest covered 4,484 Git blobs, SHA-256
`0709082675d645a7bb5330932a42ba9756fb3f0f81802cc04cb9cdf0a54804bf`.
These are the [assessment](handoff/32f6d21a0e9ab477979880ca9fa58547d35bb0fa2c644540daca9b23f6ec6a60.json)
and the [restore-only authorization](handoff/5da9dd0a578b1af13e21447ebaf629179d8bcf8e52dd0478250a3372e2204111.json).
Each filename is the SHA-256 of the entire record including its newline.
Neither record authorizes a Program invocation or a signed SDK.

The two isolated readers used Git objects from the recorded revision
and the external pins file `r10/commission/50965199490/attested/pins.json`
with SHA-256 `e63c29267fbfc4ef62c8472751372ee59b7c48ff0ec6ea94bae97196cfb56df5`. Run `tests/worker/cold_replay/verify.sh`
as in the [reader instructions](../../../tests/worker/cold_replay/README.md).
The two draft pairs, reproduced operator review and sorted directory
intervals matched byte for byte. The latter hash is
`18744bf830c613b406be058a34379fbaa7ba4240127743415baf7c626e671d4a`.
See `r10/commission/independent/50965199490-replay-A.log`, SHA-256
`e328a7e49e25c671f77eb26bc833c2a1f6a6f4b43cef6b5726dd6358f9129467`.
The 7,959 measured cache files hold 7,227,589,638 bytes. All 51
compiler images were seen. The 38 repeat directory uses were disjoint
through closure. All seven literal link records were present.

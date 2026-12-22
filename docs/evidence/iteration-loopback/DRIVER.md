# Native compiler driver commissioning

The runs below use separate engineering profiles. Every result has `releaseCredit=false`. A Rust action client registers with a private observer. The operator checks command, platform, credentials, process ancestry, graph inputs, intervening products, logs, output bytes and retirement. It rejects a previous publication and a previous build result. The application cannot import a driver receipt as a verified release decision.

## Direct control

The [direct build](https://github.com/hculap/Proven/actions/runs/50869296119) at `ac63a22be7bdb05ce792017c37b93f9ee51362e0` used the original pinned image `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`. The ZIP digest is `71e2e336088c115ad780282116bb9a99dd19db5da43e616debf1c4a375e6a329`. The control [roster](../../../toolchain/iteration/driver/pilot.json) has SHA-256 `9f07e1d82b1fdfce53d35194db7f548aaf8e9d2211cf3205237ae57de287d469`.

Three attempts at an independent process observer did not complete. All observations below refer to `rehearsal-loopback-1` under `iteration/evidence`.

| Controller and hosted attempt | ZIP SHA-256 | Observation |
|---|---|---|
| [5a06740e6c9707bdde1a9962efd6f74910250adb](https://github.com/hculap/Proven/actions/runs/50906558369) | `7e87e633cff3c3d2570532fa62a74f48de5f533e1f04f05d9948fdcbab9f7df4` | `result/cold/stderr:49` refused a changed compiler. Only 37 receipt files established completed prior observations. The unexpected pathname was unavailable. The revision after this requires same-process pre-exec custody and a live match of the intended image, rejects foreign images and logs an unexpected pathname digest. |
| [a694aaa4b45464ca9ac2e8ae76404c8ead04357e](https://github.com/hculap/Proven/actions/runs/50909390771) | `78f22a9d1ff21a31e1e70e232eb9a77bdb3eeaaf7845d435d6e2d69eb8c49f10` | `driver/driver.log` records a failed disconnect assertion in `exact_frames_and_disconnect` before commissioning. The next revision retained the assertion, added a duplicated descriptor control and isolated the process-spawn tests. No confirmed single cause. |
| [169b6ed45350e1ccdb2959994cacda6e92de0450](https://github.com/hculap/Proven/actions/runs/50910023996) | `f96f9ed0f7811f01e626b763d7567d59c1d1d4ddc0cd75202af9998adb7ae6b5` | `result/cold/stderr` reports a completed cold build with 65 actions. `guest/stderr` (SHA-256 `3a3233814bb7b967f0ccd890181557acc449c2a6852dc04e2edb7308b6506f5e`) rejected the output tree in `collect`. The combined size and symlink diagnostic cannot distinguish the two. The roster accounts for 388 regular outputs under app. The graph also declares Bazel runfiles. The raw tree was missing from this attempt. |

## Separately identified Rattle

[Build 50908240245](https://github.com/hculap/Proven/actions/runs/50908240245) at `215f214aaef7036cbd1443308ec26e43ef2bd4fb` rebuilt the worker from a disposable copy using [the build script](../../../toolchain/worker/ticket/build.sh). The pinned checkout remains unchanged. The new image SHA-256 is `19cf540ab0bdd142737f5bb611b5e2c4ad41b36becc0bf9ee588d8a744fecc7f`, with source identity `3ec75dc0940a2b19`. The digest of the five-file [projection list](../../../toolchain/worker/ticket/projected.sha256) is `1bd89fae7f66ba9bbeed51c9d4d02cd785ed9648fa42427eade75acb5647c42f`. The [acquisition rules](../../../toolchain/worker/ticket/acquire.py) also pin the raw worker and source evidence archives.

The [separate direct control](https://github.com/hculap/Proven/actions/runs/50910203295) at `91a2d707cb76dd04bed77e617a59c4a4a1868fd3` invoked this image afresh through the measurement wrapper. Artifact `17483994910`, ZIP `fb2ede79afd4e8967ddfc780704716a8eff8160598900b0f6ab069ea8239769d`, inner archive `f929c07253276b48a9c0c04a1e75f9877cbc982c221fe6d6d52eb70fb06ca72e`. The following intervals are seconds in `result/findings.json` and application action counts from the respective `verified.json`.

| Phase | Graph | Build | App actions | Publication |
|---|---:|---:|---:|---|
| Cold | 23.164172 | 560.737676 | 5 | a22fa292 |
| Changed | 0.868845 | 7.431339 | 5 | eee3c86b |
| Broken | 0.765674 | 2.752324 | 3 | None |
| Repair | 0.719296 | 4.965276 | 5 | eee3c86b |
| Independent unseeded control | 0.717324 | 8.181256 | 5 | eee3c86b |

The broken log identifies the proof hole at `app/proofs/Lib.antt:9:41`. The five graphs have SHA-256 `d77cc1ff3b97e7aa3d39ac75813b084a77b7204465b991a277dd80ff4f8e1a16`. In each positive view the verdict and publication match the original compiler. The bodies and both theorem products differ across compiler identities. Preserve both profiles. The separate [candidate roster](../../../toolchain/iteration/driver/ticket/pilot.json) has SHA-256 `6be12f728fa529459d7e59f607baf52994521265b594dbad2dac104a441291a6`. Rebuild it offline using a verified extraction of the second control.

~~~sh
python3 -IBS toolchain/iteration/driver/ticket/derive.py "$result" "$new_review_directory"
cmp "$new_review_directory/pilot.json" toolchain/iteration/driver/ticket/pilot.json
for file in pins.json roster.sha256 worker.pin
do
  cmp "$new_review_directory/action/src/$file" "toolchain/iteration/driver/action/ticket/$file"
done
~~~

The explicit comparison binds the same operation roster, application sources, graph, all source edges, verdicts and publications. Changed compiler products must be consumed under their actual digests. Both positive controls still run. These controls supply expectations for an independent live-session experiment at `ce225a57bfe7ba2657e97349c2566459528975ed`. They cannot establish its result.

## Live session admission

[Run 50913858910](https://github.com/hculap/Proven/actions/runs/50913858910) at `ce225a57bfe7ba2657e97349c2566459528975ed` failed in its cold phase. ZIP `5f211376b20fa9be293c71e9c8b1fb8f4fb502a210a7b65735973b554f57eba5` contains `iteration/evidence/guest/stderr` (SHA-256 `10b7a565755e8dd571a6a36e8473927502f109b379ecb93c4d125f0a97357fb2`). JVM descriptor 36 disappeared during the observer's scan of PID 17. A disconnected driver refused to continue. No action approval or timing is inferred.

Commit `4160e4db` requires a complete new descriptor inventory for that race. The original task must match on both sides, the correct listener must still be held, other errors are terminal, and continuous churn fails after eight incomplete scans. Neither the idle inventory nor the required caller identity changed. The ARM suite `r10/initial/pilot-churn-01.log` passed 126 checks. The separate `action-controls-04.log` passed 19 controls, including distinct enrollment, prior direct records, failed-ticket retirement and repair. Reproduce in a read-only test guest with `/data` bound to `result` from the original 50869296119 and with an empty writable temporary directory.

~~~sh
python3 -IBS toolchain/iteration/loopback/test_handoff.py -v
python3 -IBS toolchain/iteration/driver/ticket/operator/test_tickets.py -v
python3 -IBS toolchain/iteration/driver/ticket/operator/test_actions.py -v
~~~

[Independent review](review-origin/REVIEW.md) replayed the four archives and the derivative roster. The coordinator ran [the same reader](review-origin/review.py) in a second offline, read-only namespace. Its output matched [result.json](review-origin/result.json) at SHA-256 `598565b5ed8ab5edc3006cb430f1def91919d55200dcb30742c0e8f7550eba8e`. It includes every actual spawn, both cache transitions and every measured output difference. It confers no authority on the subsequent live worker.

## Retained auxiliary outputs and authenticated clients

[The witness comparison](WITNESS.md) also provided the actual auxiliary
file names and bytes for the measured Hello target. Commit `ce48777d`
checks that layout in [runfiles.py](../../../toolchain/iteration/loopback/runfiles.py).
It requires the private directories, the embedded absolute workspace
targets of all three runfiles links, the 301-byte manifest
(`7e4ce17197f47259fa3bf710c2046c5d311aee1603860bb4bf58539f97995d0f`)
and 14-byte repository mapping
(`664b1d137951e26bf69bcd778768e3acc5ff57f950c1a8b0d77729f7328424b0`).
Both action pilots compare the auxiliary inventory before and after the
regular file census. These links are only classified by lstat and readlink,
never traversed. No primary output is exempt. [Controls](../../../toolchain/iteration/loopback/test_runfiles.py)
include a modified link and wrong regular bytes. Original failed observations
are unchanged. The two replacement pilots are separate from the SDK tests.

The [graph transport pilot](graph-failed.json) at `ab548a2cba248855f0b297d10a653c4884f8cbbe`
**failed** before the edited build. On that run the full binary graph and
the JSON graph had different local identifiers and different outer order.
The first pair took 1,321,632,859 and 571,095,537 ns in JSON then binary order.
One pair establishes no speedup. The corrected [comparison](../../../toolchain/iteration/graph_wire.py)
in `42ba6a91` matches the references, ordered payloads, dependencies and
multiplicities through a bijection. The independent observation and
coordinator replay of run 50917285243 produced the same JSON record
(`20eed7243d65093dc62078a01623ced6cdbce8d1d646bc28945c39b469f83de9`)
and covered 749 actions. Neither transport has replaced the product's
evidence reader.

The SDK assembled by [50917659498](https://github.com/hculap/Proven/actions/runs/50917659498/job/157178096679)
was unsigned. Source `0d078ec5aaf845e69a7a4aeb3d9b610a54f50680`,
receipt `a274795a1b791e5ca6f7d44b9d501718413d532d41ad54aa4083fe60e72ee9d5`,
CLI `b8a8e3c47c13701de662540069a37c988d33347742f5aaf91b50856d48e6fdb5`,
SDK lock `803e91f94acac7f76c1d892c1deaacd164694f7204dcbfdd36cba05823560818`,
archive `aadc14279322299863d20ad8a75da4ad7a23cbb20a1ffd52340e818a3817311e`,
artifact `17488547652` ZIP `aa927ae57785bf3d5eafcf9fcfbbf32616c94e465c3d86ec6d10bb074f19e7ce`.
In this engineering profile the installed client reuses only measured
read-only SDK contents under an unbroken lease. Mutable application inputs
are checked anew. The reload enrollment is separate from the strict proof
profile. The observer authenticates the watcher's process, raw events,
listener ownership, served bytes and current ELF across each request.
[The separate reader](../../../toolchain/iteration/loopback/reload_review.py)
replays the held guest evidence. Neither enrollment confers signed acceptance.

~~~sh
python3 -IBS toolchain/iteration/loopback/test_rust_reload.py -v
python3 -IBS toolchain/iteration/loopback/test_reload_review.py -v
~~~

### Recorded joins

* [Direct action run 50917121022](https://github.com/hculap/Proven/actions/runs/50917121022)
  at `cb993faee6cb0cd99f39c5dc513b6c56973f791a` completed all five build attempts, including the
  failed proof. Artifact `17489997983` ZIP SHA-256
  `a6aeaff2fa203eea93042c997d42b9a882fb9ffd650b319a0ad9e58b58171d35`,
  inner tar.zst `eaa53dfc259dadd488de9cf207e2855b74a4e20e0f6930931c2d7ef241d1c2d6`.
  The coordinator replayed `action_study.review` from the original controls,
  receipts and result directory. [direct-action.json](direct-action.json)
  is the original response, SHA-256 `7aceff1e63f1b24988d23e288ae4df4d1081b18bfeccbcb7747edaa7ad665ea9`.
  The wrapper handled 54 cold and 4 changed compiler calls. The pilot intervals through return from the build
  for changed, rejected, repaired and unseeded control were respectively
  20.162476614, 9.549409190, 16.629614597 and 20.399083566 seconds.
  This confirms the direct path only. No qualifying save-to-response window ran.
* [Projected worker run 50917100452](https://github.com/hculap/Proven/actions/runs/50917100452)
  at `ce48777de39a2601ee5b7860ac2bb69cd6b265b9` stopped at the cold post-PV idle check, before
  the first accepted program. The captured diagnostic is `retained compiler child, cwd or file`
  from `tickets.py:219`. It does not distinguish the four checked conditions.
  Artifact `17488773693` ZIP SHA-256
  `7e32afb78df1ef9e38b060b92590641afcf46cbcfa5c8aa63be0770bcbb86c71`,
  inner tar.zst `a102cdc6def1ce21900f9237881b4a18bcef66ed804dc3b64336a80178aabf69`.
  All four checks remain mandatory in `52173431`, with distinct diagnostics.
  The 20 ticket and action controls passed with the read-only prior sample mounted at `/data`.
* [Strict client run 50920735670](https://github.com/hculap/Proven/actions/runs/50920735670)
  at `819d7ca83c8cb61aad7f0d1f81101b27bfe5342e` recorded five broker commands and a second
  successful Bazel process exit. The Rust peer then recorded `unexpected peer EOF`
  and outer custody terminated before recording the edited client status.
  This fails the changed view even though its Program took 8.922299392 seconds.
  Artifact `17489711687` ZIP SHA-256
  `0cf9cada856f24ccc879a64d2551d0b39df00b49a314cb8055ad1236bbf839dd`,
  inner tar.zst `66da3899fade6f5d708cafb10379aa58625a7ff4432e152f1d61c67e5739a53f`.
  See `result/peer.stderr`, `native/broker/requests` and `native/chronicle`.
* [Graph comparison 50920213675](https://github.com/hculap/Proven/actions/runs/50920213675)
  at `42ba6a91c29c7e36f6f5215218915d5bc023246e` completed [seven paired comparisons](graph-pairs.json).
  Artifact `17490835229` ZIP SHA-256
  `01018308b778fa3c40803c4bcfe259ce758c01442a829d170b585ab3ac402db6`,
  inner tar.zst `8f920aa316e10c6b36107bd46ab556e534c82b33b7329362e1d109cb8fcff1d5`.
  The median observed graph intervals were 716,741,408 ns for JSON and
  317,966,483 ns for binary. The first command performs analysis and the
  second has already analyzed inputs. These are engineering intervals in
  alternating order. They do not establish end-to-end gains.
  Replay the independent reader on the extracted absolute result directory
  with `bash docs/evidence/iteration-loopback/review-graph/read.sh "$result"`.
  Expected output SHA-256 `e6706f189b812e5fa8c759d3f0a00cd5cd1e0c1bb4cf2fe79368c0c9a50c2449`.

### Reload measurement and custody refusals

* [Reload 50921243576](https://github.com/hculap/Proven/actions/runs/50921243576)
  at `095bbe4d7d2807b68fa5c8e74b9a1ca09d8c4ae0` used unsigned SDK run 50917659498.
  Artifact `17490089577` ZIP SHA-256
  `cbbbefc44bfdd39166825976982c98dad76f08b1ee1b8cfa6b832e08e03cd8d5`,
  inner tar.zst `8f0fb27c3d1ac9f91c3dcb8bfeb8d1d486aa24b9c16c2b577d06f4f9b309ba6f`.
  The original [reader output](reload-15.json) has SHA-256
  `21b145fb57f8a79f36bba3bc30d5f242f9bff2dd96c6b0b112124039a99663bc`.
  Replaying `loopback.reload_review.review` from the plan, native inventory, guest
  stdout and all records with `iteration/state` mounted read-only at `/state`
  matched it. The initial interval was 111.961856331 seconds. Edit, proof
  rejection and repair took 13.612980924, 7.117632469 and 13.322645041
  seconds respectively. All exceed LAT01. The watcher served the three
  accepted views under distinct process IDs. The rejected view had no new service.
  The edited interval includes 927.81 ms in Graph and 10,068.16 ms in Program
  from `native/broker/requests/*/command.json`. The remainder includes
  watcher, preparation, inter-command and post-build work.
* [Ticket 50921995131](https://github.com/hculap/Proven/actions/runs/50921995131)
  at `52173431419417d8701a2871cdd3bba392722225` failed at idle custody. Artifact `17489858452`
  ZIP SHA-256 `9fa47dd9eb0d5cb4b9875111f69ec459dccfef598844f9c14bdd937263a1aef8`,
  inner tar.zst `30b1fc629cdf1ba3e0aaf06b5dd4a1696721c174ef9c4d9d2dbaa1e65df004f4`.
  The bounded diagnostic in `guest/stderr` shows three pipes and six
  extra descriptors in task 683. Compute SHA-256 over each absolute link
  target without a newline. Entries 15 through 17 match the known
  `/sys/fs/cgroup/system.slice/memory.{max,current,stat}` in that order.
  Entries 12 through 14 remain unidentified. This agrees with a lifetime
  extending past the request in `antt-meter/src/lib.rs`. We retain the
  rejection and require the complete idle census after every request.
* [Build dump 50922916646](https://github.com/hculap/Proven/actions/runs/50922916646)
  at `a37420313be552c2a4a208d0021a227d343e586c` failed with `missing requested local dump broken`.
  Artifact `17491615262` ZIP SHA-256
  `ef12eb41bb33ffe552f9c423d5765d397bea91a3b52a233e39b0c305a1744a71`,
  inner tar.zst `1c22819e78c6ac9b8a43660ca553f372e91977ad6cc4411ce2593c4816b3491e`.
  Of six requested `analysis.pb` files, only cold, dump1, dump2-baseline,
  dump2 and repair exist. The independent graph reader observed 749 actions
  in each available dump, with zero argument or parameter file rows.
  A dump alone fails §15.2 even in those successful builds. Keep the
  targeted query with complete arguments on every view.

## Completed anchored process observations

Both captures use [unsigned build 50923936909](https://github.com/hculap/Proven/actions/runs/50923936909) at
`ace63fad67cb066c8ff38df051a52c417ba3887a`, receipt SHA-256 `7b696e4e2ec57fa65282e2b149c9d70620f816b690aa53d7c1db395eba1d4eba`,
CLI `ae8763cbcefbace9da63b6d5c3d6dc93a76221cdef41043fabcd21d26227f2db`. Commit `27beeee440225ef2e8adf5a598328f191c0f51bb`
restarts a complete descriptor census on a vanished link under the same held
process directory. It permits up to eight attempts, preserves the checks on
every live handle and refuses access errors or unstable directories. The two
new successes do not establish the exact cause of the earlier EOF.

Mount the extracted `iteration/state` at `/state` read-only. For each
observer call `review(out, sha(plan), read(plan), read(out / "native-inventory.json"), (out / "guest/stdout").read_bytes().splitlines())`
where `out` is the extracted `iteration/evidence` directory and `plan`
is its `controls/plan.json`. The entry points are `loopback.rust_review`
and `loopback.reload_review`. Both coordinator replays matched each
receipt before and after the separate transport observer update. Durations
below are in seconds in order of cold, edit, rejection, repair. These are
Hello observations. Neither capture exercises the LAT02–04 domain.

* [strict 50926278111](https://github.com/hculap/Proven/actions/runs/50926278111) at
  `3b9ed0b4aba9c373cc9b149128ddcfb130f0ea49`. Artifact `17491129292` ZIP SHA-256
  `ec4739b75f6807fd85a602995c92330d58b2d04eb3b77aac265cedbf198d264b`, inner tar.zst
  `94a8f887d9fcbccfdfa028d6a2e82ba88ee01687cca85e1d688790b08ec716f4`.
  [Original receipt](strict-18.json) SHA-256
  `8f9f8f2744cdda7db5b28d599bdcdf492df62f729bbae3b6ac98b9b5d97cc75b`.
  Elapsed 107.850423774, 12.648711691, 6.820922946, 11.678734383.
* [reload 50926296326](https://github.com/hculap/Proven/actions/runs/50926296326) at
  `f3221b55cb65803289c325e665259b5ea6517d9f`. Artifact `17491748368` ZIP SHA-256
  `dcb55b8b7e3685bf3e09f47d398c360c2abdf0047c910069e747b99ea3396820`, inner tar.zst
  `45b9196ea62e69876a8aa46cd6883eb79fffc0d466bb128a465161c8d0e0c441`.
  [Original receipt](reload-19.json) SHA-256
  `39dbdc950c94da5dad94d682c69cf1488721ae42ed8f4b5224981917a29848e1`.
  Elapsed 109.209033902, 16.966922077, 9.264861212, 17.414299407. Every warm interval exceeds LAT01.
* [strict 50930550406](https://github.com/hculap/Proven/actions/runs/50930550406) at
  `e29db9ae0f57b92a39fc7c7f6747983026307caf`. Artifact `17493519642` ZIP SHA-256
  `2a366c376eabcbdba9acd996085cae97742a1e322825b8e7826cd21d71d14584`, inner tar.zst
  `63950c32f02836c1707d6b5becbe3a02de08842a332bd1b1ce56e020d227fc48`.
  [Original receipt](strict-20.json) SHA-256
  `808d366c048aee3624b51cfb40bf75b60eb650e1b85af7d889a33cc80ca8206e`.
  Warm graph on the unsigned SDK. Valid edit 11.635782949 s, refusal 6.474930223 s and repair 11.798200297 s. Both positive windows exceed 10 s. This Hello control does not measure the required signed domain runs.
* [reload 50930557463](https://github.com/hculap/Proven/actions/runs/50930557463) at
  `bc900d5a3121c2fc52194ce31c9e8e2b0bf1f005`. Artifact `17492389193` ZIP SHA-256
  `ee40ce16104a8ee231e9a574fa377b77d61f40ef0ddaebac44b36fb9f09c0e29`, inner tar.zst
  `fa14a25f526943b5f1ad6038da472266b5a6ee80ac541c5bde4bc33886f9e7af`.
  [Original receipt](reload-21.json) SHA-256
  `4162befcf9aecfa365c87153496c16478103f4a166442a4585971f0ac36740a1`.
  Warm graph on the unsigned SDK. Hello valid edit 16.074802527 s, refusal 8.810682325 s, repair 15.935420090 s. All exceed 3 s. The independent replays of both original receipts matched. No release credit.
* [admission-prove 50933176059](https://github.com/hculap/Proven/actions/runs/50933176059) at
  `1ea8e78282bd5e0d24c364712ab3346db45d4119`. Artifact `17493733926` ZIP SHA-256
  `e1c5e583667f755b4f5dd7ba1d4c74d3e7896907327861e0700a891b17ae68ab`, inner tar.zst
  `aa91655b1a79d085934ab5ec79f4ca2a06fce19b9ddb5cef108dd188ce5622ae`.
  [Original receipt](admission-prove-22.json) SHA-256
  `54f9c7f30324fe7a97d24caebf65f49d3020703510407af3b46a6269a92bdca0`.
  Admission full proof on unsigned SDK adc9bb22. Change 18.409668129 s, rejection 9.865082628 s, repair 17.987368552 s. The two positives exceed LAT03.
* [admission-dev 50933200472](https://github.com/hculap/Proven/actions/runs/50933200472) at
  `5e450d2d441c22782881215526c7b80cf1e18d46`. Artifact `17495701799` ZIP SHA-256
  `dd791df08146ca17903ab086dd4b8208425bd46ddfaecf0fe64b0c875658c285`, inner tar.zst
  `604b4494857c1bbe35327d6c37add67f0fb2ea8bec0d9bca681a52df46d2f09a`.
  [Original receipt](admission-dev-23.json) SHA-256
  `7be7020f2024eb6f3a6b81b696dd6490d9014110cf1ef137dc98a0fec4daae7e`.
  Admission reload on unsigned SDK adc9bb22. Change 14.699774133 s, rejection 8.145232640 s, repair 15.265835102 s. The two positives exceed LAT02. Both independent Admission replays reproduced exact receipts. No signed speed credit.

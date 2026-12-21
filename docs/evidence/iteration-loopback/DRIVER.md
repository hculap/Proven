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

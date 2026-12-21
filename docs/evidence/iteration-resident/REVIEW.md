# Independent review of the unsigned resident watcher

**FAIL. The endpoint session stopped on the broken edit. The domain session missed every warm limit.** The [resident rehearsal](https://github.com/hculap/Proven/actions/runs/50874850794) provides no release, authorization or latency credit. Its controller was `22865b93cfcd8581a2d5f2508bd8713dd71df8f7` and its SDK source was `12b6335d7331775f4ab22aeffd2e98461e801b5b`.

## Measurements

Times are seconds from the raw monotonic event boundaries in each job's `iteration/evidence/result/events.jsonl`. A successful development window ends after the first correct HTTP response. The [approved limits](https://github.com/hculap/Proven/blob/22865b93cfcd8581a2d5f2508bd8713dd71df8f7/docs/POC-ITERATION-SCOPE.md) apply separately to each warm edit. Setup is recorded separately and the baseline carries no warm limit.

| Source and result | Cold | Edited | Broken | Repair | Warm limit |
| --- | ---: | ---: | ---: | ---: | ---: |
| [LAT01 endpoint, FAILED](https://github.com/hculap/Proven/actions/runs/50874850794/job/157030938876) | 131.793153232 | 128.089281255 | No closed window | Never reached | < 3 s |
| [LAT02 domain, OVER_BUDGET](https://github.com/hculap/Proven/actions/runs/50874850794/job/157030938101) | 111.564931845 | 108.033208495 | 95.779885915 | 106.585222589 | < 10 s |

The endpoint job retained only the baseline and edited window files. Its guest returned 6 and the hosted job exited 1 before the audit stage. The third frame, `watch/generation-3.output`, records `RELOAD_FAILED` with `BUILD_FAILURE`, a null goal and no published ELF. The controller expected a specific proof refusal and stopped. The frame time cannot replace a completed window.

The domain guest and observer both exited 5. The archived `audit/stdout` matches the retained independent replay byte for byte. The baseline, edit and repair each published a freshly checked program. The broken edit reached the strict verifier, reported `OPEN_GOAL` and produced no new executable.

## Failure analysis

The endpoint run `p-cdcfed9dec6f6465236883d8d0ba7f1b` retained the graph, spawns, build events and original program log. Both application theorem actions failed on the named hole in `app/proofs/Lib.antt` at line 9, column 41. In `build/link/program/launch.log`, line 29 records a scheduler notice immediately before the production diagnostic. Its 12 jobs match the theorem command and its reported 2100 MiB matches the [pinned AnTT message format](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/antt/crates/antt-elab/src/session/options.rs#L918-L932). The earlier notice on line 24 belongs to a successful runtime theorem. The application test theorem has no notice. These lines explain the diagnostic ordering. They do not establish the cause of the timing misses.

The original proof reader rejected this ordering. A candidate reader accepted the existing failed theorem pair after checking an optional single leading scheduler line, the recorded thread count and the unsigned memory field. It still required the full original diagnostic checks. Controls rejected wrong counts, malformed memory values, repeated or altered notices, changed goals and added errors. This isolated check leaves the captured CLI failure and incomplete session unchanged. A new measurement is required.

## Evidence checked

- The [distribution job](https://github.com/hculap/Proven/actions/runs/50872113723/job/157021428104) succeeded. Its retained receipt archive, inner payload and file checksums agree with the SDK records in both guest captures. The SHA-256 of `result.json` is `976870fc1ec07444ee81b9bf445a9f8966b6285e45db196cbd568bf79b1b78b0`. The available run snapshot was still in progress.
- Both job logs record the SDK ZIP digest `2102a9df1e1b755fe7f08420bbfbe13b919575daf497a830409554219095affe`, matching the retained artifact metadata. A separate copy of the full SDK ZIP was unavailable for this review. The SDK manifest, bill of materials, lock and before/after installation inventories agree.
- The [endpoint](https://github.com/hculap/Proven/actions/runs/50874850794/job/157030938876) and [domain](https://github.com/hculap/Proven/actions/runs/50874850794/job/157030938101) ZIP digests match the records and upload logs. I checked the inner archives, per-file seals, controller inputs against local Git objects, guest identity, resident selection, saves, frames, listener identities, HTTP bytes, proof graphs, uncached actions and publication hashes. For the completed domain audit I also reconstructed every checker record and action-link digest.

The review was offline. It used the retained records as its acquisition boundary and ran no subject executable. The evidence supports engineering diagnosis only.

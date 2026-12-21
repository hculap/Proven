# Independent review of the unsigned iteration preflight

**Speed fails. The installed job remains failed.** This review is confined to the unsigned SDK at `72cf8a3ed4d2fc702add735df1f726dbbd1c8357` and the captures below. No signed release decision or owner approval transfers to this subject.

## Timing and admission

The [timing capture](https://github.com/hculap/Proven/actions/runs/50865367514) shows that all 15 warm saves across LAT01–04 missed their exclusive limits. Its 5 cold baselines are separate. The fastest warm refusal took 13.422901504 s in [background](https://github.com/hculap/Proven/actions/runs/50865367514/job/156997868696), measured between events 5787 and 5956. That run stopped at the development check. There was no production build.

The timing captures contain 15 fresh publications including cold runs, 4 strict refusals and the development refusal. I linked the publications to executed actions, protected obligations and service processes. The endpoint repair restored the baseline bytes under a fresh invocation and listener. The 1,434 HTTP exchanges in the timing captures support observed behavior only.

The [admission capture](https://github.com/hculap/Proven/actions/runs/50866382160/job/157001431342) shows 3 publications, 1 strict `OPEN_GOAL` refusal and 8 policy refusals before verification. The policy controls provide no verifier-sensitivity credit.

## Installed execution

The [installed job](https://github.com/hculap/Proven/actions/runs/50858962143/job/156986868247) recorded exit 0 for the application exercise and collector, then exit 6 for the execution observer and installed driver. The machine index remains `UNREVIEWED`. Its SHA-256 is `7b3f417e6aa6d3dc8a948a39b32963815c016017dc8c264d1c23557c7ae9434d`. The bound observation ID is `0c1f7f6d48e344e1311e012a9926645148b676b7ac51ea35a18926beccf47509`.

Independent decoding of the installed `exercise/events.perf` stream gave 29,158 records with zero reported losses. The 45 CLI roots account for 5,044 product execution events. The sole observed Python process was the separate operator. I found no observed CLI delegation to Python.

| Purpose inferred from the installed stream, compiled tools and recorded actions | Pending events |
| --- | ---: |
| Bazel JVM and JDK spawn helper | 36 and 576 |
| Process wrapper and Linux sandbox | 538 and 36 |
| Rattle compiler, including two diagnostic trials | 128 |
| Runtime and application test harnesses | 13 and 1 |
| Published HTTP application | 1 |
| Total | 1,329 |

I classified each pending event using ancestry, command envelopes, pinned helper inputs, raw spawns, diagnostic runfiles or published executable observations. In the installed index, `check/432` is the compiler child of `hello.tests.dev`. Its own spawn stream is empty. The reconstructed diagnostic launcher agrees with its runfiles, and the executable path, device and inode match `check/405`, `check/408` and `check/418` within the same worker. These records support a native theorem trial. They cannot establish the exact transient bytes or argv, pair simultaneous spawns to individual compiler processes, or exclude an embedded interpreter. This assessment concerns purpose only.

## Evidence checked

I compared retained run metadata, job logs, ZIP digests, inner archives, per-file checksums and controller inputs against local Git objects. I streamed the complete unsigned SDK archive and checked the SDK inventory, pinned Bazel members, compiler, launchers and Rust call sites. I reconstructed timing boundaries, HTTP exchanges, checker records, proof and publication bindings from the raw captures. Every rounded duration and linked job in the measurement table agrees. All 158 numeric leaves and 24 action-link digests in `observations.json` agree with the timing and admission records. The compact file was reproduced byte for byte with SHA-256 `421370bc057ae57e19ec8732ca3d2c467530ffbddb7bc00617f8e7139f20d99b`.

The review used retained records offline and ran no subject executable. It provides no independent authentication of acquisition, signed qualification or release credit.

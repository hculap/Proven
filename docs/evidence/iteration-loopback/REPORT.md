# Hosted loopback commissioning

**The retained capture supports a warm Bazel server on a separate loopback through the edit and an orderly shutdown.** This is an unsigned engineering observation. Release credit remains false.

## Evidence

- [GitHub Actions run 50881013770, attempt 1](https://github.com/hculap/Proven/actions/runs/50881013770) and [artifact 17473141020](https://github.com/hculap/Proven/actions/runs/50881013770/artifacts/17473141020) are identified by the retained `run.json` and `artifacts.json`.
- The original ZIP SHA-256 is `79dfd07cbae66bc6bc6b067af99433b7c38eb022a33cbc44845b4711944f648f`. Its single compressed tar member hashes to `83c44d37b54309f863a738a17f45b46682b066a0de0327c64dca661ebfc3e5a1`. The external pins match the archive bytes and the complete 343-file `iteration.sha256` inventory.
- All 53 archived engineering files match `inputs.sha256` and Git controller `8b38722d31a8611ec848f71f22e86daf9621d330`. The graph, action projections and edit match the earlier `toolchain/iteration/hostcost.py` and `toolchain/cli/hello-control.json` at `22865b93cfcd8581a2d5f2508bd8713dd71df8f7`.
- The unsigned package in `artifact.json`, `build.json` and `manifest.json` points to run `50872113723`, revision `12b6335d7331775f4ab22aeffd2e98461e801b5b`. The lock, CLI and lock-file entries reproduce the guard's 101,086-member inventory digest `28fe915b53f2243b29b352a52743e588a0405ff0460b770868e468f0bf407c10`. The recorded installation summaries agree before and after the exercise.

## Independent observations

The paths below are relative to the archived `iteration/evidence/` directory.

| Observation | Evidence |
| --- | --- |
| The dropped observer was inner PID 1 on `net:[4026532317]`. Its sibling was PID 3 on `net:[4026532376]`. The processes shared the recorded sealed SDK mount and held distinct stdin sockets. | `guest/stdout` guard and armed records, `result/admission.json` |
| The four query/build samples report the same JVM PID 12, start tick 20765, listener `[::1]:34901`, socket inode 13830 and embedded Java digest. The observer namespace had no TCP listeners. | `result/{cold-graph,cold,changed-graph,changed}/transport.json`, corresponding BEP starts, `sources.json` in the replay bundle |
| Shutdown reaped the JVM with status 0, then observed both listener lists empty. The outer supervisor reaped peer 113 and observer 111 with status 0, in that order. | `result/shutdown/transport.json`, final `guest/stdout` record, `guest/process.json` |
| The exact five-file edit and both source maps reproduce the caller in `app/src/witnesses.rt`. Both theorem actions and the bodies action consume its generated digest. | `controls/edit.json`, archived `iteration/state/guest/my-api/out/*/{source,generated}`, both `spawns.json` files |
| Each raw aquery projection contains 749 actions, 194 Rattle plans and 3 parameter sets. Both match the baseline projection. All four BEP invocation IDs are distinct and bind the intended command, configuration and working directory. | Both `*-graph/program.json` files, per-command `command.json`, `transport.json` and `events.jsonl` |
| Cold executed 5 application and 6 runtime actions locally with 49 external disk hits. Changed executed all 5 application actions locally and reused the prior runtime. | `result/{cold,changed}/spawns.json`, both graphs and the SDK-backed `result/changed-index.json` |
| Cold took 57.996165609 s after generation. Changed took 15.170009778 s since observed save and 9.029946521 s after generation. | Recomputed from `result/{cold,changed}/window.json` monotonic endpoints, ordered against command and transport clocks |

The application verdict consumes the application bodies and theorem plus runtime bodies and typing. The test theorem is a separate successful action. Publication consumed the verdict bytes and the BEP output digest agrees.

| Phase | Verdict, publication and BEP output SHA-256 from the phase's execution log and BEP |
| --- | --- |
| Cold | `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc` |
| Changed | `eee3c86b892abc5eb9a128e11921536610202af91dea35a95346891c7e07100f` |

## Scope

The replay reads the pinned archives as data. It independently checks the recorded transitions, action graph, concrete spawn files and command lineage. It relies on the retained platform metadata, the reviewed guest and its live checks for the kernel credentials, process ownership, mount topology and actual filesystem bytes. The Python and setpriv hashes identify the observed hosted system binaries. The Java launcher hash was separately obtained from the pinned Bazel archive. The evidence omits raw kernel tables, RPC files, the full installation and the resulting native binaries. It supports point-in-time observations only.

The commissioning peer and observer share a UID, writable work and result directories. The guest assumes trusted engineering tools. The experiment ran no watcher or HTTP service. There is no evidence here of a production broker, adversarial isolation between those tools, repeatable latency, a signed installed profile or a release verdict.

To reproduce, use the data-only replay instructions in `README.md`. Full machine-readable results are in `replay.json`.

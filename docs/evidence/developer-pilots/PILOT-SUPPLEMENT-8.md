# Independent replay of the second warm diagnostics pilot

**All 16 warm windows met the provisional five-second budget on this worker.** This is an unsigned engineering observation. Both the guest and the independent offline reader exited 0. No result from this pilot establishes a signed SDK release, a publication verdict or an agent benchmark.

The source is `98d80fdbe51f02ed57a35270760727d69adb4c2a`, [GitHub run 50797037207, job 156761417880](https://github.com/hculap/Proven/actions/runs/50797037207/job/156761417880), attempt 1. I checked the externally supplied authentication digests, the complete 11,508-file manifest and the inclusion of all 108 quick records at the same relative names and hashes. The trusted reader in `3a81d31f6e95f4fb7ed393b8b34a3c2741b189cd` replayed the captured inputs without invoking archived software. The read-only [evidence map](PILOT-SUPPLEMENT-8.json) retains the prior failed budget observation and separate jobs. The [pair comparison](PILOT-PAIR-8.json) binds the common workload and the distinct CLI identities.

| Evidence | SHA-256 |
|---|---|
| Full authentication | `32b3b2b2f2b18b51dbd0b82265f0edcf67cf2d92ab675ced3058201eca4a5cb3` |
| Full file map | `da6d71ad427c1a96572943cc13885303b46db9d7faff202d767c8f6ed7c21110` |
| Raw event sequence | `09d2f26944fdc511f0fd568579275f1a29c37747a344fef1a11d20edbc6b67fe` |
| Measured intervals and frame index | `6959c07d04e5f21b92b5b0a4c9e1bd3e0ebfbe9564ce7eb89348b8fb6b72d734` |
| Offline replay | `75e83613df14304ad5881410be756e7a3421fadc8a5d5d84197f5f0f7514210c` |
| Evidence map | `9a4f1a58a8f4712b49f0d411fd08e5605abd550639e8d718a3807d8a9861a0d6` |
| Pair comparison | `0f55cf4408e47639f74534c41e1f93c7ef2d1f8c87d3179b10ccb69d44e9bf9f` |

## Timing and behavior

I independently subtracted monotonic event timestamps and checked the frame bytes against the original observations. The cold unfiltered check took 292.482596360 s. An unchanged filtered baseline took 3.615740141 s. The warm observations below use seconds and preserve all windows, including multiple measurements of the same call. For MCP, startup includes a fresh process, discovery, listing and describe. The first client to inspect the edit also has a measurement from the beginning of the file edit.

| Warm transition | CLI | MCP tool | MCP with startup | First result from edit |
|---|---:|---:|---:|---:|
| Filtered break, CLI first | 3.195844637 | 2.001171166 | 2.487214158 | 3.282845813 |
| Filtered repair, CLI first | 2.356222952 | 2.009388067 | 2.498351989 | 2.360557955 |
| Unfiltered break, MCP first | 1.915245837 | 3.635110220 | 4.170452949 | 4.174997889 |
| Unfiltered repair, MCP first | 2.694014796 | 3.398083513 | 3.885373594 | 3.889535966 |

Both clients saw the same edited answer, corresponding source span and OPEN_GOAL, then the restored answer with no error. The four broken checks returned 4. The four repairs returned 0. The independent replay matched all 25 final checker records to the starter authorization, four describe calls and ten generate/check pairs. No diagnostic represented a formal verdict.

The module-level trace shows the proof and its generated theorem reopening, while an earlier independent prerequisite retained its valid bytes. The repair follows an actual one-declaration refusal. On the filtered restoration the checker could reuse prior matching groups. The unfiltered repair rechecked both groups. The first unfiltered error also changed the filter, so that one transition does not establish a single cause.

## Interpretation and remaining evidence

Runs 50795381087 and 50797037207 match on the guest reader files, compiler, upstream cache, initial empty state, staged lock, invocation sequence and edits. The provisional CLI binaries have different SHA-256 digests. The only Rust source difference is a test in `integrity.rs`. Keep the two worker measurements separate. Neither erases the six budget misses on run 50792167983. A clean signed installation and independent review remain necessary.

I also checked the installed path logic statically at `3a81d31` and the controller input freeze at `cede6f6`. The ungranted CLI and observer derive the same cache directory from absolute application path and SDK lock digest. On clean dev and strict suites the expected ledger has one starter decision and eleven exported run decisions. Each successful fresh generation has generate, build and publication. The deliberately broken generation stops before publication. Review drift prevents checker activity for the stale strict request. Reload polling, listener shutdown and validating an existing prior record create no further decisions in this exercise. These are expectations for a future signed capture. Earlier dev and strict pilot archives predate complete private request retention.

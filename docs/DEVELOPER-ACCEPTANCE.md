# Mandatory developer workflow

**Release blocked.** [Owner decision](reviews/developer-decision.md) and [exact inputs](developer-inputs.sha256). This hold is cumulative with [the PRD matrix](REQUIREMENTS-MATRIX.md) and every SDK, G7, G8 and G9 row. Verification requires independent review of a single installed candidate.

| Requirement | Status | Implementation and checks | Result or gap |
|---|---|---|---|
| [Automatic loopback reload](../tools/proven/src/host/watch.rs) | IMPLEMENTED_UNVERIFIED | `proven dev` and tests/sdk/developer suite dev | Need one session with a valid edit, failed edit and repair, response, run, snapshot, published ELF and process identity per transition, stale and shutdown controls. |
| [Warm CLI and MCP diagnostics](../tools/proven/src/host/incremental.rs) | IMPLEMENTED_UNVERIFIED | `python3 -IBS tests/sdk/warm_latency.py docs/evidence/sdk-r8/timings.json` and suite checks | R8 at 7dde374, signed run [50764891098](https://github.com/hculap/Proven/actions/runs/50764891098). [Exit 1](evidence/developer-r8/warm_latency.exit), [143.796 s edit, 143.783 s CLI, 149.347 s MCP, 138.143 s repair](evidence/developer-r8/warm_latency.log). Need all four within 5 s plus measured diagnostic content and same-function edit and repair through both clients. |
| [Incremental background proofs](../tools/proven/src/host/background.rs) | IMPLEMENTED_UNVERIFIED | `proven prove --background`, status and cancel, suite background | Require actual AnTT reuse and invalidation through the dependency closure, stale changes, supersession, cancellation, failure, replacement and valid proof. |
| [Fresh strict builds](../tools/proven/src/host/build.rs) | IMPLEMENTED_UNVERIFIED | `proven build --strict` and suite strict | Need executed full-program verdict, publication, exact ELF, warm positive followed by broken proof and stale dependency controls. No credit for diagnostics or prior evidence. |
| Clean installation and independent review | PENDING | Signed distribution and offline audit, all four suites | Need cold and warm timings separately, command logs, SDK and source pins, cache origin, diagnostic and action records, executable identities and review of the final candidate. |

[Development commands and status meanings](sdk/DEVELOPMENT.md) · [Collection and qualification](../toolchain/developer/collection.md)

## Installed candidate R9

The [signed SDK](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.8-r9) at `eb28db19e760a4a5729c2cd87b154959b521aa1c` ran the [four suites](https://github.com/hculap/Proven/actions/runs/50807289345) with [controller](https://github.com/hculap/Proven/commit/38c848f71af841f77ffb909f02790b93fa75224a) and request SHA-256 `0964981ba35e641a3366f24af8acc3cacbad2a7b351cd6503f63f07e00c57696`. The [collector](../toolchain/developer/collect.py) authenticated all workers. The isolated exercise replay re-expanded each original archive, checked 24 distinct invocation directories and exactly matched all hosted audit outputs. This intermediate verification does not assign independent credit.

| Suite and job | Transport receipt SHA-256 |
|---|---|
| [dev](https://github.com/hculap/Proven/actions/runs/50807289345/job/156796173618) | `bc7c4f4788876c0d0a0cf0a235b85e2dc851007c4099072b8d78d2337034d312` |
| [strict](https://github.com/hculap/Proven/actions/runs/50807289345/job/156796174068) | `06e9d1cf6742a401c7ee5964d918ff711fbdcdeecaa45ebd780a8cdcf66b206d` |
| [checks](https://github.com/hculap/Proven/actions/runs/50807289345/job/156796174308) | `4fefda4955173e2018d839e0ce07b1e9e0fb78cb0c52c5b3b7f0e3ae2b55670f` |
| [background](https://github.com/hculap/Proven/actions/runs/50807289345/job/156796174001) | `3d4bdf4b1cbafb6ab298a196ad03ea7dfdcaaa7785ad58cbb12a75505d9e9670` |

* The checks worker recorded 182.498 s for the cold check. Its 16 warm windows all met the provisional five-second cutoff. The maximum was 4.145 s including MCP startup, editing and diagnostic delivery. The repair took 4.038 s including MCP startup. CLI edit and repair took 2.711 s and 2.239 s. Separate signed [SI05 observations](https://github.com/hculap/Proven/actions/runs/50803165632/job/156794409498) measured a 107.599 s cold check and 1.845 s from edit through diagnostic. These timings apply to the two observed hosts and inputs.
* Automatic reload required 163–172 s per full generation on the dev worker. Initial ELF `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc` changed to `eee3c86b892abc5eb9a128e11921536610202af91dea35a95346891c7e07100f`. The broken edit exited 4 with no executable. Repair restored the edited executable. The strict worker recorded the same repaired digest after fresh verification.
* The background worker submitted six jobs in 0.544–0.689 s each. Cold, replacement and repaired inputs published. Broken, superseded and cancelled inputs carried no positive verdict. The four transport records closed 227 checker records in total.

Keep the hold until the final SI05 and installation decisions are linked to these exact bytes, the full qualification reader passes and an independent reviewer signs off all conditions.

## Engineering checks

Implementation at 42de098, [harness](../tests/sdk/developer/README.md) at 31eeaa4. Offline ARM tests ran with the locked compiler and dependencies using `cargo test --locked --offline --all-targets` and `cargo clippy --offline --locked --all-targets -- -D warnings`. The test log SHA-256 is f057f610716e720f10e92a6278896d0e8c86e4880a3b4d218060f6ec1ecd466f, with 140 passes and 40 ignored tests needing other inputs. Clippy log SHA-256 is 5a75b2ae760c068c275aa9b0dacf44662c426691b728ab598bf33758b1647151. The [first hosted pilot](https://github.com/hculap/Proven/actions/runs/50786531189) uses a disposable, unsigned installation. Its results cannot lift the hold.

### First four disposable pilots

These are unsigned custom hosts over a previously verified SDK, executed on separate free Linux x86-64 workers. No participant was enrolled. Use [the collector](../toolchain/developer/collection.md) with the full package and the corresponding commit. Receipt digests below identify `authenticated.json` in each acquisition.

| Exercise and source | GitHub attempt 1 | Full receipt SHA-256 | Observed outcome |
|---|---|---|---|
| checks at e7eaad6 | [50786531189](https://github.com/hculap/Proven/actions/runs/50786531189) | 67e2d3a3015cecab037d4906234de9cb6e8ba75b85c067a3542493a377ab2631 | FAIL. CLI elapsed times in the response were 479,520 ms cold, 7,470 ms warm and 3,988 ms for the broken edit. That edit returned exit 6 instead of 4. No repair or MCP result. |
| dev at a89ef6c | [50787142386](https://github.com/hculap/Proven/actions/runs/50787142386) | 6131298416be219936db4f6728e068a02a453de347a342a0d08244793010a0b0 | One session, three checked listeners, OPEN_GOAL on generation 3 with no listener. Independent unsigned replay SHA-256 82b8bda59546195f96b228b598a86d1da25333d0caffb37918941bb56379c8e1. |
| strict at 17af0d7 | [50787297696](https://github.com/hculap/Proven/actions/runs/50787297696) | 0b7693b1142f9b4e72449f2483ca7af40363928ce1a4fe8005f69c3f02a8dc07 | Three fresh publications with a broken proof rejected and stale dependency refused. Independent unsigned replay SHA-256 368f9996c10e21e26eed44c1a9750f398f031f0fa44f66712823ba2deaa5082d. |
| background at 8688db9 | [50787958558](https://github.com/hculap/Proven/actions/runs/50787958558) | d531f87ec499f261f28a5043284a01ad39fe9b1aa2952dfaf94e7af7614cfd92 | FAIL. The cold job produced a checked verdict. The broken job stopped before the build with exit 6. Later controls were not reached. |

Both failures had the same residual line in `check/link/dev/0/launch.log`. Compare SHA-256 e78bb370708835bf03d847cd7e3503f5a0d5fbf80ba2c0b36f60af8fa9e0e01e and 47de50175a844a44c2cd5ab1df3f633a04a3e3b3a7e18b5aaaa9ffb81a754ae1 in the first and fourth archives respectively. The by-need loader printed `888 of 25`. The loader counts transitive items while the header counts local items, as confirmed in the pinned AnTT source at `antt-elab/src/session/files.rs` and `artifact.rs`. The earlier parser assumed a subset and hid the proof hole. Correction 6ab2f7b recognizes the two canonical counts independently, rejects overflow and preserves raw stderr. The earlier synthetic 3-of-1 case is now explicitly positive for this observed format.

At 2df30c1 a trusted private, per-installation diagnostic index pins only read-only upstream contract and compiler copies. Each new copy is measured by SHA-256. Before and after a completed, reusable warm trial, direct regular paths, ownership, permissions, single-link status, the pinned digest and Linux device, inode, nanosecond mtime and ctime, and size must match. This relies on a trusted local filesystem and an exclusive operator state directory outside application control. An interruption or internal failure leaves no reusable seal. The index is not portable. The remaining files, including application inputs, local runtime, scripts and AnTT cache data, are hashed on each pass. The independent audit hashes the resulting files. Strict proofs use a fresh workspace and the full SDK checks. On ARM the locked tests recorded 145 passes and 40 environment skips (8ad6c569fcb4344ed660ccf8f84f8afba1fd7d3a406725b07dc84b1f7b82bad3). Clippy with warnings denied passed (3f3edd0786f2b3c09e8f21d3c2862025db5b3a8145148074a1ed23b097a85f16).

### Further disposable pilots

[First observations](evidence/developer-pilots/PILOT-REVIEW.md) and [independent replay](evidence/developer-pilots/PILOT-SUPPLEMENT-7.md) include all failed and superseded measurements. For the checks suites the 16 warm windows cover CLI and MCP, filtered and unfiltered, broken and repaired edits, startup and end-to-end timing. All must pass on one installation. Durations below are seconds.

| Workflow | Role | Cold | Edit to CLI diagnostic | Repair via CLI | Edit to MCP diagnostic | Repair via MCP | Result |
|---|---|---:|---:|---:|---:|---:|---|
| [50792167983](https://github.com/hculap/Proven/actions/runs/50792167983) | checks | 235.926 | 3.500 | 3.488 | 6.019 | 6.168 | FAIL. Six warm windows above budget. |
| [50792181339](https://github.com/hculap/Proven/actions/runs/50792181339) | background | separate | — | — | — | — | Three fresh publications. Failed, superseded, cancelled and stale jobs confer no verdict. Both stopped jobs were unclaimed. |
| [50795381087](https://github.com/hculap/Proven/actions/runs/50795381087) | checks | 144.472 | 2.019 | 1.978 | 3.521 | 3.410 | All 16 warm windows within budget. |
| [50797037207](https://github.com/hculap/Proven/actions/runs/50797037207) | checks | 292.483 | 3.283 | 2.361 | 4.175 | 3.890 | All 16 warm windows within budget. |

The last two launches used the same workload and production code at 2c2c3e2, but the CLI builds differ. Keep them separate. The [second independent review](evidence/developer-pilots/PILOT-SUPPLEMENT-8.md) covers the entire capture. The second raw measured.json SHA-256 is 6959c07d04e5f21b92b5b0a4c9e1bd3e0ebfbe9564ce7eb89348b8fb6b72d734. Full acquisition receipt SHA-256 32b3b2b2f2b18b51dbd0b82265f0edcf67cf2d92ab675ced3058201eca4a5cb3. The two improvements at 2c2c3e2 overlap independent digest computations and shorten the wait to observe a completed child. The immutable SDK manifest is parsed once per process, with a fresh measurement of its authenticated bytes on reuse. Every strict build still runs the complete verification and publication.

ARM tests after fb71ec6 passed 146 with 40 environment skips, SHA-256 48c2848307d45aea5a84fcd00dfda55edfd0a5b9da31b3faf7518920cc5393ac. Clippy with warnings denied passed, SHA-256 4220d47faaaa364de2aea2181b9c3d1f909dc44c6a3ac50b261df406a5804413. At cede6f6 the eight offline suites for trial diagnostics, developer auditing, collection, qualification and purpose checks passed 97 tests, SHA-256 afcdb682638cd0e9c4cba9a1fee1a6c521a59c65c729a5643d807eefc2218dff. They cover separate live and sealed private records and the final installation-to-session join. The signed workflow and independent final review remain outstanding.

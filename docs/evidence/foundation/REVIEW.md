# Independent foundation review for R9

**Verified at the original experiment scope** — M0, M1, B01–B06 and T01. **Open** — N01 and G1. The compiled service and release require their own evidence.

Reviewer `codex-foundation-release` compared PRD §§04.4, 06, 09–11, 13–15 and 17 and the backlog at intake `b2197f319872420d25a995afd0b5db1ecdd0af6f` with R9 `eb28db19e760a4a5729c2cd87b154959b521aa1c`. Both files are unchanged. [Pins](pins.json) identifies the original commits, host records, command files, action logs, proof products, measurements and signed SDK evidence. [Replay instructions](README.md) identify the archived jobs.

## Findings

| Criterion | Source and observation |
| --- | --- |
| B01 | Independent source builds [50523829763](https://github.com/hculap/Proven/actions/runs/50523829763) and [50527820481](https://github.com/hculap/Proven/actions/runs/50527820481) agree on generated inputs, stage 1 and final compiler bytes. Both handoff archives contain the same compiler, matching the recorded stage 4, stage 5 and installed hashes. The measured repeat rejoins all 2,679 ordered MIR batches. |
| M0a / T01 | [50549998132](https://github.com/hculap/Proven/actions/runs/50549998132) uses the repeat compiler. In `tools/cat`, input and output equal `hello` plus LF. The checked external project from upstream `tests/outside` published an ELF matching its verdict and exited zero. |
| B02 / M0b | The same run's `network-tests` records both manual targets passing uncached. In `network-probe/transcript.jsonl`, one live ELF and PID listened only on IPv4 loopback, served two split exchanges with embedded text, closed an idle client in 505 ms and served the next client. The Rattle probe uses native sockets without FFI. |
| B03 / M0c | In `proof` the total maximum program and unchanged repeat published identical ELFs and exited zero. Changing the first return to x passed body compilation. The non-test theorem rejected `larger.returns-then-x-y-clause-maximum` at line 8 for x = 0 and y = 1. The separate parse error was INVALID. Interruption exited 124 with timeout set, an ERROR. |
| M0 / T01 | Tools, real TCP and proof diagnostics meet §04.4. The selected transport is native. |
| B04 | The owner decision in `docs/reviews/owner-decisions.md` covers the §09 relation and dependencies. Compared the separate `inventory-proof.md` review, signed-source oracle and [50554364778](https://github.com/hculap/Proven/actions/runs/50554364778) inputs. Independently recalculated all 26 rows of `m1/witnesses.json`, including exact stock on both keys and each refusal. |
| B05 / M1 | In that caller the total reservation requires valid stock and request only. The disjoint exhaustive guards, natural debit, exact receipt, unchanged refusals, frame and guarded subtraction cover V01–V06. Lookup by value covers valid-ID reads in V09. Initialization and next-state validity supply the V10 foundation. The checked caller exercised both handlers, including exact depletion, and exited zero. Invalid reads through dispatch and finite-history induction remain separate service obligations. |
| B06 / M1 | The isolated `m1/inputs/faulty` copy changed only the ID 1 subtraction. Body and test validation passed. The non-test theorem rejected `reserve.returns-then-id-eq1-clause-balance` at line 44. V03 would require 13 = 10 from (10,4) and (1,3). The verifier separately supplied (1,0) and (1,1). No faulty publication or execution appears. The unchanged repeat rebuilt under a distinct invocation, published identical bytes and exited zero. |

## Evidence checks and boundaries

I read local captures as data. I executed no captured program, build or verifier and made no live service query. I compared the complete M0 and M1 tar contents to both checksum ledgers and regenerated their source digests from Git. For each probe and caller I matched Bazel command and invocation, graph arguments, actual compiler and source inputs, body and theorem actions, verdict dependencies, publication copy and archived ELF where produced. The negative cases stopped before a verdict. The M0 library log establishes 30 executed proof actions from 44 plans and 179 digest links. The M1 upstream prewarm reused 51 actions. Application proof and publication ran afresh.

From the copied capture directory, selected independent checks were

```bash
python3 -IBS cold.py unpack 50523829763 50527820481 50549998132/review 50554364778/review
cmp 50523829763/rattle 50527820481/rattle
(cd 50549998132/review && sha256sum -c --strict --quiet checksums.txt)
(cd 50554364778/review && sha256sum -c --strict --quiet checksums.txt)
```

The independent reader also ran from the repository root with `python3 -IBS "$D/check.py"` against private scratch. Its SHA-256 is `0d352e9fc48e17d6463294c0166e3ab810642d3f27f192e3d6def362b4a1029c`. The original workers' exact arguments remain in their command records. [Resource measurements](resources.json) give 13,022,460 ms across the repeat bootstrap stages and 5,828 ms for M1's warm development check. The full caller build measured 445,978 ms with 8,831,904 KiB maximum process RSS in `m1/app/build.metrics.json` and `build.time`. Sampled session memory can miss peaks. Development checks carry no verdict.

A01 relies on recorded intent. A02–A03 retain trust in AnTT, the frontend, upstream interfaces and exclusions, controlled cache, build tools and evidence custody. The initial bootstrap records package and OS hashes. The repeat and probes include measured guest filesystems. M0 and M1 recorded Linux 7.0.0-1020-azure, x86-64-v3, AVX2 and loopback only. A04 still assumes correspondence with the upstream Linux model. Under A05–A06, classification and network behavior remain reviewed observations. The probe gives no HTTP proof.

For [SDK workflow 50803165632](https://github.com/hculap/Proven/actions/runs/50803165632), I matched the retained verification subjects, signed manifest, both assembly receipts and lock files, the complete R9 source ledger and sampled compiler bytes against the bootstraps. I relied on the retained signature verification. The M0 source fixtures and M1 caller tree are unchanged in R9. The Inventory handler blocks and shared predicates match the caller source. A production verdict still requires the actual generated closure.

**N01 and G1 remain open.** The R9 reproduction preflight at operator revision `593c1d6dba0196e061798597fd69c93f7183a33d` supports checkout and descriptor identity. The supplied opening record for run 50800418236 gives no final comparison. T14 requires a second clean Inventory run with matched effective inputs, IR, OpenAPI, claims and decision, separate ELF hashes and explanations for differences. It also requires isolation and distribution checks and a clean model-free replay of the successful T13 submission. Preserve both pairs and use `docs/operator/reproduce.md` and `docs/operator/replay.md`. This review confers no release decision or permissions.

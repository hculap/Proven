# Mandatory developer workflow

**Release blocked.** [Owner decision](reviews/developer-decision.md) and [exact inputs](developer-inputs.sha256). This hold is cumulative with [the PRD matrix](REQUIREMENTS-MATRIX.md) and every SDK, G7, G8 and G9 row. Verification requires independent review of a single installed candidate.

| Requirement | Status | Implementation and checks | Result or gap |
|---|---|---|---|
| Automatic loopback reload | PENDING | `proven dev` and tests/sdk/developer suite dev | Need one session with a valid edit, failed edit and repair, response, run, snapshot, published ELF and process identity per transition, stale and shutdown controls. |
| Warm CLI and MCP diagnostics | BLOCKED | `python3 -IBS tests/sdk/warm_latency.py docs/evidence/sdk-r8/timings.json` and suite checks | R8 at 7dde374, signed run [50764891098](https://github.com/hculap/Proven/actions/runs/50764891098). [Exit 1](evidence/developer-r8/warm_latency.exit), [143.796 s edit, 143.783 s CLI, 149.347 s MCP, 138.143 s repair](evidence/developer-r8/warm_latency.log). Need all four within 5 s plus measured diagnostic content and same-function edit and repair through both clients. |
| Incremental background proofs | PENDING | `proven prove --background`, status and cancel, suite background | Require actual AnTT reuse and invalidation through the dependency closure, stale changes, supersession, cancellation, failure, replacement and valid proof. |
| Fresh strict builds | PENDING | `proven build --strict` and suite strict | Need executed full-program verdict, publication, exact ELF, warm positive followed by broken proof and stale dependency controls. No credit for diagnostics or prior evidence. |
| Clean installation and independent review | PENDING | Signed distribution and offline audit, all four suites | Need cold and warm timings separately, command logs, SDK and source pins, cache origin, diagnostic and action records, executable identities and review of the final candidate. |

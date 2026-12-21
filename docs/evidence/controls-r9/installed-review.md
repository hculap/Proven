# R9 installed checker controls

**All recorded installed controls behaved as required.** [Job 156796749830](https://github.com/hculap/Proven/actions/runs/50807461579/job/156796749830) exercised the signed `sdk-v0.1.8-r9` Hello starter and default read-only MCP policy at `eb28db19e760a4a5729c2cd87b154959b521aa1c`. The [control procedure](https://github.com/hculap/Proven/blob/eb28db19e760a4a5729c2cd87b154959b521aa1c/toolchain/install-checks/decision/README.md#L69-L88) defines this subset of [AG05](https://github.com/hculap/Proven/blob/eb28db19e760a4a5729c2cd87b154959b521aa1c/docs/POC-AGENT-SCOPE.md#L75-L93).

| Outcome from the original calls | Count |
| --- | ---: |
| Positive | 16 |
| Missing or substituted `share/checker/program`, `SDK_PIN` exit 3 | 12 |
| Affirmative result withheld, `CHECKER_REJECTED` exit 6 | 4 |

Of the 32 calls, 10 used MCP. Invocation results, structured replies and their text agreed. The transport process exited 0 on tool refusals. Four parser checks were counted separately. Each damaged installation refused creation, check, proof, strict report, MCP describe and MCP report with no new checker request, activation or publication.

The archive contains 50 distinct checker exchanges. The host consumed 46 replies. Four captures retain the affirmative reply and corresponding storage refusal for authorization, proof, strict acceptance and display. The failed proof left build products without activating a run or installing `bin/hello`. Both strict receipts belong to the successful sample. The recovery report references its consumed proof receipt and remains `REJECTED` after losing the required strict result. Both installed publications, their verdicts and the tested binaries hash to `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc`.

The independent offline reader rehashed the original ZIP and all 12,216 files in its manifest. It checked the signed descriptor, recorded release verification, controller overlay, source ledger, SDK lock, both installation inventories, per-call state, checker exchanges, project receipts and both final report views. Collection and replay agree on custody, inventory, archive checksums and results. The [review index](installed-review.json) records the digests. No network lookup, new signature verification or application execution was performed.

These controls cover installed integration. Granted MCP actions, protected CI, formal AIV01–AIV06 review and release approval require separate evidence.

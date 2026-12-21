# Independent R7 Voting review

**Finding.** The closed trial and two clean assessments support the [independent application experiment](../../POC-SDK-SCOPE.md#independent-application-experiment) on the signed R7 SDK. Both application reports say `STANDALONE PASS`. The two workers report `OBSERVED` and the [comparison](reconciliation.json) reports `SUBMITTED_SOURCE_MATCH`. The trial contributes to G7. The framework-wide proof, negative controls and release gates need their own evidence. This review grants no authority.

I am `toolchain-review`. I contributed to the reusable generality proofs and bindings. I did not write the submission, participate in the session or issue its execution or verification decisions. I reviewed the retained records as data, running no downloaded or submitted code. [Measurements](measurements.json) identify the files, reviewers, clocks, commands, results, exclusions and role-specific artifacts. The [operation review](INTENT.md) and [input and output map](input-output.json) cover Voting under SI01–03.

## Authoring

[Run 50652656559](https://github.com/hculap/Proven/actions/runs/50652656559/job/156297551459) used trial `987f238728b89186410f055af9f14fe2`. I rehashed all 3,770 files listed in its session archive. I checked the ordered 20-frame exchange, clock and source receipts against the supervisor copies. The [registered assignment](../../trials/frozen/r7-voting.json) binds a single G7 cell, its model settings, signed SDK, execution policy, schedule and [development grant](../../trials/r7-voting/G7/plan.json). The [prompt](prompt.txt) exactly combines the public [brief](../../trials/briefs/G7.md), common assignment, operating instructions and deadline from `c846a996ac050dc76f4984c870433159bf6333e6`.

The isolation probe passed with client networking denied. The initial project was empty. The first call, `proven new voting-api`, returned all 31 files of the signed starter. I found no supplied Voting solution, Inventory source or required framework edit. The [patch](changes.patch) reconstructs all 38 submitted files from the empty start, including hidden skills. The submitted bytes match both assessed projects and the sealed scope. The [before](before.json) and [after](after.json) SDK summaries match.

| Measure | Observed | Frozen limit |
| --- | ---: | ---: |
| Active seconds, measured by the client's monotonic clock | 727.542781473 | 15,900 |
| SDK requests including discovery | 7 | 400 |
| Combined verification attempts including refused checks | 4 | 65 |

The [54 events](events.jsonl) contain 21 paired shell calls, ten commentary messages, one final response and a turn completion. The controller records zero interventions. The [seven calls](end.json) exited 0, 0, 0, 3, 0, 0, 0. Call 4 received a static `BODY_BOUNDARY` refusal for a shadowed name at `bodies/get_poll.rt` line 2, column 9. The next three diagnostic checks succeeded. The last checked the exact submitted file digests. The measured session supplied no strict verdict. The [receipt](receipt.json) closes one submission within every [Voting limit](../../trials/experiment.md#limits-and-failure-handling).

## Two independent installations

[Primary](https://github.com/hculap/Proven/actions/runs/50655606013/job/156306792095) and [reproduction](https://github.com/hculap/Proven/actions/runs/50655606013/job/156312508832) used the [signed SDK](../sdk-r7/descriptor.json) at `7401ad6ebaa7fc51324fbec66a004ba59309ebcb`, lock SHA-256 `ccf5637ec8c3eb7af2b0d5ea4f11e900dc00221ade1b614eca77627ad9b6eb1d`. I checked each operator grant, read-only application identity, CLI image and command result. Both jobs ran check, OpenAPI comparison, strict proof, test, mutation and strict report. The last three commands referenced that worker's proof run. No model call or source edit was needed for replay.

| Application run | Report SHA-256 |
| --- | --- |
| `p-434c976e5ae7bca248e2d18e427e9204` | `c56310e71a6ecd04ab610265f72a4f9ad6158f1d17e33375e729880c20a62711` |
| `p-a865371520e5ef3dfce30d701c952153` | `e0121598909a38170e3f372d8980d56ec06cba3f67751fe6fe4e415845eda507` |

* Both jobs agree on the 14 generated files, normalized decisions, nine required properties and four public OpenAPI operations. The two Bazel invocation IDs differ. I checked the 11 executed action records per job, including the application theorem, verdict inputs and publication edge. The checked verdict payload, published file, retained Linux x86-64 ELF and observed process digest agree at `ae28c8981143708b23506eb567f2449c65fe8e3d11170741d31f5c5d693ef8ee`.
* Each application run has 17 consumed checker records, covering ten authorization decisions, six proof decisions and the final strict decision. I checked the process result, challenge, exact response and attached file hashes. The strict receipt binds the tested payload to the reviewed scope and all three passing checks. No application axioms were listed. Both reports retain the same 12 upstream exclusions.
* The independent observers record ten application tests and 13 runtime tests per job. The three mutation controls respectively passed unchanged, failed syntax checking as INVALID and recorded the deliberate deadline as ERROR. Neither negative is a semantic kill.
* I recomputed the 490 protected SDK probe outcomes and matched every expected response digest in both inventories. Separately I decoded the 1,424 raw request and response pairs in each worker's independent HTTP stream. I compared framing, response status, headers, JSON and state with the brief and a separate state tracker. Every pair matched, including the exact OpenAPI bytes at SHA-256 `6156206f3db0803765f20536f7df53994d6b11bf92e6cad4801b75f205cab708`. The first 1,418 exchanges drove all four counters from zero to 100. Of the 400 successful votes, 200 occurred while the other option in that poll was full. Two further votes per full option were refused. Six exchanges after restart confirmed fresh state. Both streams agree byte for byte. HTTP is tested and remains formally unverified.

## Evidence limits and disclosure

The primary inventory lists 2,857 files and the reproduction lists 2,864. I rehashed all 675 and 682 retained entries respectively, plus both manifests. For compacted files, including raw Bazel logs and the SDK quickstart HTTP files, I cross-checked the authenticated inventory and observer records. I did not redownload those raw files. The independent HTTP event streams and both application ELF files were present and read directly.

I screened the exact 38 project files and eight selected session and comparison records listed by the proposed manifest at SHA-256 `262ec1240c72f3c28a5ec55eda3d522e6d3a274810951ffcab96fe735f9f1bfa`. I checked decoded event content, commands and outputs, patch and nested records. I found no credentials, personal contact data, private host path, hidden thought stream or reusable authority token. The logs contain public examples and guest paths. The endpoint and project names are synthetic. Preserve the refusal and the distinction between diagnostic and strict evidence when publishing.

| Reviewed input | SHA-256 |
| --- | --- |
| Authenticated authoring receipt | `d70d908687393c5320e4cbdf58338a4e536dac01a09689c448c62767209b82bb` |
| Sealed assessment plan | `1bc1ba5a98610304227bd250f9add7df79c2537c030bbbd17715657c1159916d` |
| Collection index | `198d3adaf4fc6970c4966c196360c2f977b1ebb4028d378b27e9a2367b9d0ac9` |
| Comparison | `03f551dc1a6369167582d906f33c316d32fe81f98e6024695635d1b0636c5cf1` |
| Measurements | `3c8138516f827a33d5c6b2ed488e4f5479274a8f39c771b623bb1875ffdc1e8a` |

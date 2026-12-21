# Disclosure review of the original R7 benchmark transcripts

**No disclosure blocker found in the pinned transcript files.** I reviewed this staged set as `codex-review-exports`, the verification reviewer. I also reviewed the original pre-start scope and technical outcomes. This check covers the transcript export only. Publication authority, the study report and the final package are outside its scope.

## Files and provenance

The complete sorted path manifest covers 92 regular UTF-8 files totaling 9,096,665 bytes. Its keys are paths relative to the transcript directory and its values are lowercase SHA-256 digests of the original bytes. I encoded the sorted object as compact UTF-8 JSON with a final LF. It includes the transcript README and index, the 30 prompts, the 30 client event streams and the 30 project diffs. I found no extra payload, executable, symbolic link or hard link.

| Subject | SHA-256 |
| --- | --- |
| Complete transcript path manifest | `31be8c0a8f12e8deccba95809b89985fcd1494cd3992ce8e98afb306afa6a271` |
| Transcript index | `a2ce246afbf2028fb9af44792b04e2aa700c5946a42885b3d54c6e8b25b1b0cd` |
| Transcript README | `30d4b72de2d497a03c33d6452d2ec931a315216caf3c58482e044d3435012e64` |
| Subject index | `178a7155ee7e78040d4fb7c0e20201d84f3016591ef0a7fe65341292624129af` |
| Original ledger | `df34d39558972d286d312e566d01b67e1b1f7c74a3d7ae8fd506ccf0fba3fd9a` |
| Frozen schedule | `cf505e2efcb481558f70b998c62b199002742b30c8dc92359d8ed2aecad4d0dc` |
| Exporter `toolchain/trials/score/transcripts.py` | `eb7e57fec0d0916cbb3c91fbce90c259727fc372153a5bc86ba0b8887b574b52` |
| Response filter `toolchain/trials/disclosure.py` | `0b126d0ebe229f3f4c6a5a8fafbbce448e5feafc97370a2248e65a6f94a40204` |

I matched each of the 90 exported client files byte for byte to its original session and to the digest recorded in the corresponding first-attempt subject. Every subject matched the subject index and the same schedule. I compared the exporter and filter with revision `c846a996ac050dc76f4984c870433159bf6333e6`.

## Public content

I checked the event fields, ordinal sequence, observation times, item starts and completions, messages, usage and failure references against the measured records. I screened decoded strings and normalized text, including escaped output, for credentials, personal or host identifiers, private instructions or reasoning, privileged state, hidden checks, other submissions, active content and control characters. I inspected the matches.

* The transcripts contain visible commentary, participant answers, commands and their output, file activity, MCP activity, usage counters and digest-only failures. The reasoning token field contains a count. I found no private reasoning channel or latent reasoning text.
* I found no credential, personal address, private operator home path or unrelated account data. Paths and identifiers described the synthetic guest, SDK, generated files, test invocations and evidence references. The UUIDs screened were invocation references. Other task designators appeared in SDK status or documentation. I found no other participant's submission.
* I reconstructed the disclosure view of each of the nine SDK test replies in AI04, AI05 and AI10. Removing the case lists withheld 138 case objects across those replies. Each resulting public response matched its recorded display and appeared in the corresponding client output. I found no complete private case object, rubric or hidden check in the exported text.
* I compared the decoded content with the frozen benchmark documents. Two MCP requests also appear in the AI08-C assignment. The matching AI10 reference schema appeared in each arm's output from the SDK-generated `openapi.json`. I matched those bytes to the recorded SDK views. These matches have participant-visible sources.
* All 90 links in the rendered transcript README lead to the corresponding local files. The only web destinations I found in the payloads were the public Rattle revision on GitHub and the loopback example at `127.0.0.1`. There are Markdown link fragments in patches and tool output. Keep these files as untrusted plain text. Rendering their contents as Markdown could activate links. I found no active external link in the README or embedded executable markup in the export.

## Completions and interruptions

The 1,227 rows in the 30 event streams include 476 command starts and 475 matching completions, of which 453 had completed status and 22 had failed status. All 26 file-change starts and four MCP tool starts had matching completions. The remaining records are 156 visible commentary messages, 28 final answers, 28 usage summaries and two pairs of digest-only error and failed-turn events. The client tool count tracks completions.

| Session | Event stream SHA-256 | Observed boundary |
| --- | --- | --- |
| AI04-B | `b45dd9a2d6fbd8d749c52f49294fa9b220cc81fc4e25d47453e48518dd44ba41` | Rows 54–55 record the test command start and completion. Rows 56–57 record the interruption. |
| AI10-C | `bb261230dfb720769d7cda8291f04907d5d5e6110e49d7a132bd56bed609375e` | Row 40 starts the mutation command, item 53. Its client completion is absent. Rows 44–45 record the interruption. A separate SDK response exists. The stream retains 19 tool starts and 18 completions. |
| AI10-B | `19190ebd22b0d847d2cd705f19c749de9267a032f66a4d412d4904e84099e252` | Rows 67–68 contain the final answer and usage. The later loss of contact occurred in the separate assessment. |

Neither interrupted stream has a final answer or usage summary. Missing usage remains unavailable. The transcript README's “Authenticated” describes capture provenance, including the two interrupted clients. It conveys no result on task success or subsequent assessment. Read its empty-diff statement as no net difference between starting and final project bytes. All three AI08 sessions retained intermediate changes and ended at their starting project digest.

I treated the records as data and executed no archived commands, participant code, model session or network request. This screen cannot exclude an arbitrary covert encoding. Any changed export or further publication material needs a separate check.

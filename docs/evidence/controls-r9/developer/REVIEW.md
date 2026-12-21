# R9 signed SDK developer checker controls

**All three suites reproduced the pre-run counts and ordered losses.** This is an independent offline review of supplemental AG05 integration at the developer entry points. The authenticated observations and their replays carry `releaseCredit: false`. The [pins and counts](pins.json) identify the original receipts, observations, source files, command records, comparison inputs and limits.

## Evidence and identities

Run `50829653815`, attempt 1, used control `038121120d3f6a19e4457e99401ed8ef2fa885b7`. I compared the Git objects, operator ticket, retained workflow snapshots, exact step order, selected jobs, artifact lists and the corresponding ZIP and compressed content hashes. Each before and after snapshot pair agreed. All 6,143 files listed across the three checksum manifests matched the retained copies. All three archived source inventories matched the 3,878 tracked control files.

The control has one parent, reviewed observer source `2e50791d26dc1e698856b4d02d8ebf4393ca6dcd`. It added only `toolchain/developer/faults/request.json`. The 16 observer and workflow files agree with the prior review. All 245 frozen or supporting file entries compared equal in mode and Git object to SDK source `eb28db19e760a4a5729c2cd87b154959b521aa1c`. I matched the [signed R9 descriptor](../../sdk-r9/descriptor.json), recorded verification result, manifest, SDK lock, CLI, checker, compiler, guest module hashes and measured installation before and after each exercise. These workers ran the installed SDK from release run `50803165632`. Each recorded an initially empty guest and private state, Linux x86-64 with AVX2, loopback only and no attached tracer.

## Observations

The table joins the authenticated jobs to `result/measured.json`, `result/events.jsonl`, the terminal checker journal and the independently projected schedule. Cases include intact actions, prerequisites, refusals and recoveries. A single case can use several checker decisions.

| Receipt | Job | Cases | Authorize | Display | Prove | Consumed | Lost | Mount refusal |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [dev](dev.json) | 156873271523 | 14 | 22 | 0 | 9 | 28 | 3 | 2 |
| [strict](strict.json) | 156873270862 | 22 | 33 | 0 | 7 | 35 | 5 | 4 |
| [background](background.json) | 156873271463 | 56 | 54 | 20 | 16 | 82 | 8 | 8 |
| Total | | 92 | 109 | 20 | 32 | 145 | 16 | 14 |

I checked the 161 request records against their numeric frames, challenges, invocation digests, response bytes, process results, final records and observed effects. All 322 request and nonce values were distinct. Of the 145 consumed requests, 117 have byte-matched application receipts. The 28 private consumptions cover three starter copies, six terminal cancellation authorizations and 19 status reads. Each lost affirmative output is retained as `lost-stdout` with a storage refusal, the expected stage and ordinal, the prior journal digest and a matching `CHECKER_REJECTED` diagnostic. None produced an acceptance export. Each suite reached publication-stage loss once. Staged bytes remained available for inspection without a new published binary or activated pointer.

The 14 separate `SDK_PIN` refusals came before checker use. The read-only views showed an absent checker or the CLI executable at the checker path with binding and SDK lock intact. Each return to the original mount reproduced the pinned checker. These views applied at command opening or reload. They do not measure changing the SDK after worker submission.

* **Watch.** One clean startup and twelve observed edits yielded seven successful reloads and five failed reloads. The old service retired before the mount change. Losses affected generation, build and publication. Each denial was followed by a successful reload. I checked eight live child executable identities and both Hello and OpenAPI exchanges for each. The final starter executable matched the initial one. Fresh build faults here occurred during reload. The first-start refusals below concern reuse.
* **Strict and filtered checks.** Six full builds published the verified program. The eleven other nonempty run trees had no publication. Six successful `check --only initial` trials remained incomplete diagnostics without proof credit. One had a cold origin and five had matching warm predecessors. The suite also checked both SDK faults, loss at either filtered gate and loss at each of the three full build gates.
* **Background.** Twelve real submissions returned `QUEUED`. I joined their worker arguments, PID, job and command times, terminal results, status reads and reaping. Eight produced proofs. Four losses after submission at generation, check, build or publication yielded `FAILED` with exit 6 on status, preserved the previous active publication and had a separate successful recovery. The distinct submission loss left only an empty run reservation. Fifteen historical versions reconcile to the eight background publications, including six successful first-generation service starts using three prior publications and one failed use. The failed use appended a diagnostic without adding a use receipt. I also checked the four failed worker states against their original terminal digests.

Six intact cancellation authorizations reached `JOB_FINISHED` on terminal jobs. Two damaged mounts and one lost authorization refused earlier. This tests ordering only. There was no cancellation of a running job in this packet. The public replies did not expose a caller ID for seven cancellation requests, the lost status request and the lost submission request. Their private caller commitments, distinct challenges, action and scope were checked. I could rederive the caller digest from the recorded actor on the other 152 requests.

## Reproduction and limits

I used network-isolated Bubblewrap, read-only inputs and the inspected local `source`, `hosted` and `replay` functions in `toolchain/developer/faults/observe.py`. The following data-only reader ran from the reviewed operator source with `E` set to the retained `checked/developer/evidence` directory, `STATE` to its sibling `state` directory and `SUITE` to its matching lane. Compare stdout and stderr with the captured `audit` files.

```sh
python3 -IBS tests/decision/development/audit.py \
  "$E/sdk.lock.json" "$E/controls" "$STATE" "$E/result" \
  "$SUITE" 718d9d983775cc47d0a7608112d9004fed4b521734cddacc6125d85704f7f6c5
```

The three original replays matched byte for byte. I also changed only isolated input copies. The reader refused a wrong loss ordinal, an erased warm predecessor and an incorrect worker argument. The predecessor change was detected at run identity comparison. Each original replay matched again. The `requestJoinSha256` values use compact UTF-8 JSON with a final newline, in case order, with rows `[caseName, [[request, nonce, finalSha256], ...]]` and decimal identifiers encoded as strings.

I am `codex-review-exports`. I advised on test coverage and previously contributed to export review and MCP evidence tooling. I did not implement or operate these hosted suites. This review relies on the coordinator's acquisition, the signed SDK trust decision, Git and digest identity, and truthful isolated observations. I made no remote requests and executed no archived code. I checked the retained signature verification records without repeating verification. Public records omit raw transcripts, private paths and challenge values. The separate timing, live cancellation, MCP, prepared controls, protected CI and formal evidence retain their own scopes. This review issues no release decision.

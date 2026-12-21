# R9 prepared modern MCP late loss control

**Incomplete.** The observer did not remove the affirmative result for the second proof check of `test`. The client correctly rejected the observation as a failed negative control. The evidence cannot establish how the host would have behaved if that particular result were missing.

## Recorded outcome

The retained job log and artifact identify GitHub run 50800249825, job 156772335268, attempt 1, revision `eb28db19e760a4a5729c2cd87b154959b521aa1c`. The group was `modern-late`. The producer recorded `test=FAILED` and `mutate=OBSERVED` in `evidence/decision/outcomes.json`. This job earns no group credit.

The following paths are relative to `evidence/decision/test/`.

* `004-modern-test-authorize-2/lost.json` identifies an actual loss. Its second authorization has the genuine checker reply at `lost-stdout`, a storage refusal in the matching final record, and MCP exit 6 with `CHECKER_REJECTED` and the matching request. Its original 10 decisions and reservations match its prior digest. This was the only moved result among the 20 decisions in this subject.
* `005-cli-certify-positive-1/after.json` and `006-modern-test-prove-2/before.json` agree on all previous effects and 16 prior decision hashes. The four remaining private decisions bind the same MCP invocation, run, scope, command and caller. Their order was `use-checked-program`, `test-ready`, `tests/unit`, `unit-observations`. Each output was affirmative for its own challenge, present at `stdout`, matched the terminal file inventory and was consumed without failure. The seven exported records from that run match the three certification decisions and these four calls, including the original process evidence.
* The target `unit-observations` output has SHA-256 `aa25706aa7b92e2b9827ff3eca17fda29b37055decff5dc23f8a44653a22b373`. Its consumed `final.json` has SHA-256 `87e7f7f8d85e12bfe6b9360ddcf42a29865691d13b1992440dc0c4a61e293dfc`. The response in `006-modern-test-prove-2/client/stdout` reports `TESTED`, exit 0 and the existing publication. The command and state under `retained/out/p-08a8b705f4d0bc9c3eeff059b0d9f364/` agree. The observer required a refusal, reported “refusal did not block acceptance” and stopped. No loss receipt, after snapshot or restoration call exists for that target.

## Attribution and limits

At this revision `tests/decision/loss.py` moves the original output to a fixed new name without replacement or restoration. The complete private file roster, the independently pinned affirmative frame and the matching public copy rule out that move for the target under the reviewed harness. The checker process elapsed time of 2,381 microseconds in the target process record is **not a measurement of the removal window**. A scheduling delay, missed notification or observer exception cannot be distinguished. The MCP client raises on the success response before `toolchain/decision_controls/subject.py` calls `finish()`, and the exception path of `Loss.__exit__` only joins the thread. There is no retained watcher diagnosis for this call.

## Corrective measurement

AG05 in `docs/POC-AGENT-SCOPE.md` still requires a genuine loss and corresponding refusal. Under `tests/decision/audit.md` and the attempt rules in `toolchain/decision_controls/collect.py`, use a separately authorized fresh hosted first attempt for the whole `modern-late` group. Preserve this failed attempt, all fresh prerequisites, both opening and restored positives, and the exact schedule in the original `plan.json`. That schedule requires authorization 2 and proof 2 on `test`, then authorizations 2 through 6 and proof 2 on `mutate`. Every loss must bind the correct earlier receipts, affirmative bytes, timings, storage refusal and absence of later acceptance. Keep the offline non-root marked test guest, direct pinned checker and original product, role checks and isolation. Do not retry an ordinal in place or count this earlier authorization as the proof loss.

Separately review any observer change, including preservation of observer errors when the client raises. Any replacement evidence needs the complete covered product and mode map, identical measured CLI digest, distinct hosted identities and full independent matrix audit. This review confers no execution, release or change authority.

## Independent readback

The adjacent `check.py` uses only standard Python, Git object reads and zstd. From a repository with the original Git object, set `REVIEW` to the directory of this note and run the following command against the original retained files.

```sh
python3 -IBS "$REVIEW/check.py" | cmp - "$REVIEW/result.json"
```

The reader matches the pinned job log, original ZIP, inner archive `844730a141ffa82faf618906a83d5de78625feeaad57342bb9d1e557739c2854`, file list and local call copies. Per `result.json`, it checked 4,496 archive files including the checksum inventory, 3,545 tracked file hashes, 687 retained test entries and 40 unique challenge reservations. Five in-memory altered evidence cases were refused. No archived code ran. This is a targeted offline incident diagnosis based on retained custody, not an online authentication, a complete group audit or a proof of checker soundness.

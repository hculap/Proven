# T12 transcript checks

[The inventory](inventory.py) covers [PRD §07.1](../../Proven-PRD.md#071-cli-and-exit-codes), diagnostic and report fields in §§09.3 and C, and CLI outcomes in §§15.1–2. The [verifier](transcripts.py) uses the Python standard library. It reads captured results without executing a command from a transcript.

```bash
python3 -I -B tests/cli/test_transcripts.py -v
python3 -I -B tests/cli/transcripts.py --inventory
python3 -I -B tests/cli/transcripts.py "$CONTROLLER" "$CAPTURES"
```

The [self-tests](test_transcripts.py) use artificial failures. They cannot establish CLI acceptance. The verifier returns 0 for a matching collection, 5 for missing or mismatched cases and 6 for unreadable or malformed input. Retain the original bytes of both files with its JSON result and the source revision.

## Controller record

Prepare an independent trusted JSON object before evaluating the captures. Pin the field paths, fixture-specific expectations, diagnostic details and inputs outside the candidate. Bind runtime values to the controller's actual issued IDs and independent ELF and socket observations.

| Field | Source or meaning |
| --- | --- |
| `launcher`, `repo`, `app` | Exact executable and working directory strings in the inventory. |
| `profile` | `base` or `extension`, checked separately. |
| `text`, `json` | Each workflow supplies `runId`, `elf`, `sha256` and numeric `port`. Each uses the ID from its own full prove for subsequent stages. |
| `other` | A distinct controller fixture ID with no evidence in this run. |
| `stderrMarker` | A deterministic, harmless child log line for `check.unknown`, separate from the diagnostic itself. Expect it on stderr and exclude it from stdout. |
| `fields` | Scenario name → logical field → [JSON Pointer](https://www.rfc-editor.org/rfc/rfc6901) and expected scalar. Paths are stable within the reviewed CLI revision. |
| `unions` | Expected individual errors for the priority and truncation cases below. |

The inventory supplies every scenario name and required logical field. Each selection is `[pointer, expected]`. If the human renderer uses different wording, add a third scalar giving the exact corresponding text token. The logical labels `runId`, `elf`, `port` and `sha256` require the matching variable and use the independently observed value in both views. Select a meaningful command result or specific cause for `result`, `proof`, `decision`, `goal`, `reason` and `incomplete`. Use the actual calibrated open goal for `prove.open`. The checker compares JSON types as well as values and matches whole tokens in text. The long-running dev event stream is indexed as an array, so its first event starts at `/0`.

This fragment illustrates a controller's field mapping. Names such as `summary` and `complete` are examples of paths an implementation might expose. Choose them from the reviewed interface independently of the outputs under test.

```json
{
  "fields": {
    "prove.ok": {
      "runId": ["/runId", "$runId"],
      "elf": ["/elf", "$elf"],
      "proof": ["/summary/proofStatus", "PROVED"]
    },
    "dev.ok": {"port": ["/0/port", "$port"], "sha256": ["/0/sha256", "$sha256"]},
    "test.subset": {"incomplete": ["/complete", false]},
    "test.failed": {"reason": ["/failures/0/suite", "T04"]}
  }
}
```

## Capture record

Save one UTF-8 JSON object per line, exactly one per inventory key. Expand only the inventory variables `$launcher`, `$app`, `$repo`, `$runId` and `$other` using the controller record. Preserve command spelling and order. The text workflow starts from the app directory. The JSON workflow passes `--app` from the repository. Use a fresh isolated fixture for each failure. Never run untrusted code to gather a second diagnostic.

| Capture field | Required contents |
| --- | --- |
| `case`, `argv`, `cwd` | The inventory key including its view suffix, the complete argument array and actual working directory. |
| `envRunId` | Exact `PROVEN_RUN_ID` or JSON null for an unset variable. Exclude all other environment data. |
| `status`, `stdout`, `stderr` | Integer process result and complete decoded streams, including their original newlines. For a live listener deliberately stopped after independent startup checks, record `controllerStopped: true` with Python's negative SIGINT or SIGTERM return code. |
| `reportJson`, `reportMd` | Raw report strings for strict reports, including rejection, and the working view. Capture before the next case changes them. |
| `diagnostics` | Raw Appendix C `diagnostics.jsonl` string for each priority and truncation fixture. |

The checker compares report IDs and both statuses in each property row or section. A PR-stage strict success needs all required V claims marked PROVED. It cannot grant FULL. Validate the complete Appendix C schema, trusted run membership, policy, output files, ELF provenance and full T11 matrix separately. A transcript alone cannot show that a proof ran or a listener actually served.

## Simultaneous failures and truncated output

For each `priority.*` scenario construct a controlled report fixture with independently observed failures of the indicated classes. The adjacent pairs and the combined `priority.all` case test the order 6, 3, 2, 4, 5 from §07.1. Put each failure in `unions[scenario].failures` as an object with integer `exit` and a `detail` object containing **every** original Appendix C diagnostic field. Keep duplicates. The checker compares all fields together, including the original goals, facts, spans, messages and log references. Each diagnostic in the JSONL capture must also appear in the report's `diagnostics` group.

For `unions.truncation`, give a complete ordered list of known open-goal failures of class 4. Set `firstEmitted` to the independently observed prefix length before recovery, shorter than that list. Keep the underlying renderer log and recheck logs. Supply `unresolved` as the expected diagnostic detail if required attribution remains impossible. If all errors are recovered the expected exit is 4. A partial set must retain all initially visible errors, include the unresolved diagnostic and fail with 6. This tests the distinction in §§07.1 and 09.3 without prescribing any new truncation field in product JSON.

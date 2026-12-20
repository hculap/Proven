# Disposable release decision observations

This supplementary AG05 experiment tests the external operator described in
[adjudication](../adjudication/README.md). It has no production queue entry,
state restoration, publication, signing, release acquisition or grading command.
A MATCH describes behavior observed inside a disposable test guest. The
capture always has `eligible: false`. Running the inert tests supplies no
evidence of an actual release decision.

## Exact prerequisites

Use a separate, clean, reviewed checkout of the observer source with the original
adjudication commits available as Git objects. Review the observer source,
workflow, loss observer, public files, test purpose, authorization and exact
controller diff before scheduling. Validate the parent chain and observer tip
outside the checkout. The controls branch must be append-only and private to the
trusted operator for writes. The workflow runs on a public repository and its
ticket and artifacts **must be public-safe**.

* The [operator build receipt](https://github.com/hculap/Proven/actions/runs/50598039588/job/156126452173)
  is pinned by [ticket.py](ticket.py) to SHA-256
  `2115be70731fbe3c97d428bd6dc665d7175c9129b74c59806f84e2b22bfb3c02`.
  It identifies controller `764fa8b90fdafd79491af6248460a7815f118bbd`
  over source `b7d0697fab4effd6552ca9917ee98c455f1c3e6f` and operator SHA-256
  `3b0ffaabd60cdbb66aa0def4d96b815650fa8d86da44e462467de32f7946ae43`.
  The original adjudication transport and operator sources must be unchanged.
  [The acceptance lock](../cycle/acceptance.lock.json) and
  [observer pins](../../tests/decision/release_audit.py) identify the actual
  checker ELF, binding, compiler and actions. All original hosted artifacts
  must still be retrievable and authenticated.
* Supply the independent production **audit**, with PASS, for that exact operator
  and the four measured subjects. It binds the base, extension, reproduction
  and replay and both comparisons. The build and audit provide no checker state
  or release decision. Supply the complete, previously reviewed docket directory
  including its acquisition records. Its pin is the exact hash of `docket.json`.
  The original [approval roster](../../tools/proven/examples/adjudicate/approval.rs)
  and [decision sequence](../../tools/proven/examples/adjudicate/compose.rs) require
  78 VERIFIED records and 21 ordered roles for native, or 118 VERIFIED records
  and 41 ordered roles for public. Both include any independently frozen extra
  assessment roles after that sequence. These files must already exist and
  meet the original review and trust conditions.
* A genuine public dossier must **already** have sufficient independent grounds
  for its AG05 record. No public rehearsal may bootstrap that record from its
  own expected outcome. Without a valid earlier public docket, the five
  stage-6 command observations remain unavailable. A stage-5 observation, a
  direct protocol test or inspection of the shared consumer cannot be counted
  as those observations. Without a complete native dossier even stage 5
  remains unavailable.
* Obtain a separate explicit permission and its pin from the responsible
  external operator. The authority must cover using these exact dossiers for
  transient isolated positive decisions and deliberate refusals without a
  release. Verify the reviewer's identity, mandate and decision outside Git.
  The controller checks hashes and structure. It cannot infer consent from
  text or authenticate a human signer.

The permission is one UTF-8 JSON object, keys sorted, compact separators,
unescaped Unicode and one final LF as defined by
[`canonical`](../trials/channel.py). [The reader](ticket.py) requires exactly
the following fields and provides no command to generate a decision.

| Field | Required input |
| --- | --- |
| `format` | `proven.release.controls.permission.v1` |
| `purpose` | `DISPOSABLE_NON_RELEASE_ONLY` |
| `scope` | One of `native`, `public` |
| `reviewer`, `rationale` | Accountable reviewer and actual decision with its boundaries |
| `source` | Full reviewed observer source commit |
| `operatorReceiptSha256`, `auditReceiptSha256`, `docketSha256` | Exact pins above |
| `ag05Sha256` | Exact approved public AG05 record pin, or JSON null for native |
| `exercises` | Array of strings in the order opening, missing, swapped, lost, restored |

## Commands

Run inert tests from the checkout root. They use no network, operator,
checker launch, docket, approval or measured submission.

```sh
python3 -IBS tests/decision/release_test.py -v
bash -n toolchain/release_controls/guest.sh
```

Only after all prerequisites pass, set absolute paths and independently
verified pins. Use an existing external directory `$OUT` with a fresh ticket
path. Set `$MODE` to the authorized scope. For a subsequent observation supply
`--previous "$TIP"` with the exact last **observer** control. Every new
exercise requires fresh authorization. Use no prior adjudication tip here.

```sh
python3 -IBS toolchain/release_controls/ticket.py \
  --source "$SOURCE" --mode "$MODE" \
  --operator "$OPERATOR_RECEIPT" "$OPERATOR_SHA256" \
  --audit "$AUDIT_RECEIPT" "$AUDIT_SHA256" \
  --docket "$DOCKET" "$DOCKET_SHA256" \
  --permission "$AUTHORITY" "$AUTHORITY_SHA256" \
  --out "$OUT/ticket.json"
```

This prepares a local Git commit with a single policy addition. It prints
the commit and ticket digest without moving any branch. The independently
authorized controller must check them and schedule the exact approved
commit on `ci/proven-release-controls`. No reruns. This is separate from
the adjudication branch and its continuous checker store. The read-only
workflow cannot publish a release or authenticate an observer as a
production invocation. When the job is complete, collect with the trusted
ticket digest and a fresh destination from the same clean source checkout.

```sh
python3 -IBS toolchain/release_controls/collect.py \
  --ticket "$OUT/ticket.json" --ticket-sha256 "$TICKET_SHA256" \
  --run "$RUN" --out "$OUT/capture"
```

The collector checks the run, actor, job, attempt, workflow, archive, manifests
and all control records. It saves the original ZIP and tar, hosted metadata,
`observations/`, `origin.json` and `capture.json`. A successful comparison exits
zero. An acquisition or exercise failure with intact upload is INCOMPLETE
with exit 3 and the exact `failedStep`. Acquisition failure requires a skipped
exercise. Other errors fail closed without a positive capture. Preserve every
original failure and log independently, especially any job that never sealed
an archive or could not be collected. An incorrect stage, a missed loss window,
a timeout or an unexpected refusal cannot substitute for a match.

## Isolation and retained evidence

[worker.py](worker.py) reacquires the actual binaries, four previous run
archives and authenticated inventories. It invokes only the unmodified
operator command from [invoke.py](../adjudication/invoke.py) with the fixed
scope and docket. No measured application is executed. Each exercise has
its own request digest, physical operator directory and fresh output tree.
The [Linux guest](guest.sh) runs with a separate PID, mount and network
namespace, loopback only, no shell or credentials, unprivileged user, no
capabilities, read-only operator and sealed inputs, and a private noexec
writable result mount. No production store is imported or restored. A single
fresh observer store is preserved across these cases, each checked against
the complete previous ledger.

| Exercise | Required result |
| --- | --- |
| opening | Successful exact command, normal checker response, consumed receipt and complete private views |
| missing | No checker file, direct-path failure before a request or publication |
| swapped | Genuine measured, different x86-64 ELF, pinned identity failure before a request or publication |
| lost | Genuine affirmative checker response removed from the consumption path by [Loss](../../tests/decision/loss.py), original bytes retained, storage refusal and no successful publication |
| restored | Original pinned binaries and dossier, successful consumption with a new challenge and intact prior history |

The [independent verifier](../../tests/decision/release_audit.py) requires
exit 3 with the exact failure on each refusal and exit 0 only for opening
and restored. Missing and swapped leave no new checker identities or
output. Lost may retain the source files and lineage staged before the
response. It may produce no new roles, receipt or report. The verifier
reconstructs every expected role digest, checker request, typed identity,
raw answer and final disposition from the four prior strict inputs, the
independent roster and the measured commands.

The genuine operator generates private reports and copies its consumed trace
in scratch during positive controls. It has no alternate testing code.
[The worker](worker.py) checks their hashes and status fields, retains a
projection and disposes of the private tree between commands. This requires
space for a second transient copy of the input trees. The external permission
must cover this temporary copy. The output archive omits report views,
binaries, docket files, measured source trees and any restorable production
package. It retains the allowlisted raw actor logs, checker records, role
bytes, strict bindings, file ledgers and decision fields. It is intentionally
insufficient to serve as a released report. A collector can verify the
digests and projected status, relying on the reviewed worker for the
ephemeral view checks. The production actor is unmodified, so the externally
reviewed test permission, isolated controller and production collector's
separate ref, format and custody rules form the non-issuance boundary.

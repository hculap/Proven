# Unverified preview for daily work, full proof for release

**P0 · Owner decision of 22 December 2026.** Daily edits run without a
proof, the way Rattle itself iterates. The full proof follows in the
background. It remains the only way to a checked executable, a publication
or a release. The [decision record](reviews/preview-decision.md) keeps the
question, the table and the answer.

## What this replaces

| Approved text | Change |
|---|---|
| [PRD](../Proven-PRD.md) §07.1, `proven dev` | The command may also run an unverified preview of the current source. "Latest checked ELF" and "Refuse mismatches" describe the checked executable. |
| [Developer scope](POC-DEVELOPER-SCOPE.md), `proven dev` | "Match the response to the new checked executable" applies to `STARTING` and `RELOADED`. Match a preview response to the unverified executable of the same edit. |
| [Iteration scope](POC-ITERATION-SCOPE.md), LAT01–LAT04 | The operations and ceilings below apply. A provisional result can stop the clock of LAT01 and LAT02 only. |
| [SDK scope](POC-SDK-SCOPE.md), SDK03 | The checked launch and its checks stay. A preview may appear before it. |

Everything else in these documents stays in force. That includes PRD §15.2
and T11. Strict commands, tests, mutations, reports, publication and
releases still reject `--unproved` and any partial result. The five-second
limit for `proven check` is unchanged.

## Limits

| ID | Measured operation on a warm installation | Required wall time |
|---|---|---|
| LAT01 | Save a simple endpoint edit to the first correct loopback response from the unverified preview in `proven dev` | Under 3 seconds |
| LAT02 | Save a business logic edit to the first correct response under the same conditions | Under 10 seconds |
| LAT03 | Save an edit to completed full-program verification and checked ELF publication, via `proven prove --strict` and separately via the proof that follows the preview in `proven dev` | Under 30 seconds each |
| LAT04 | The same measurement for `proven build --strict` and independently for `proven prove --background` through terminal `PROVED` | Under 30 seconds each |

The approved table names one preview limit and one proof limit. It does not
name LAT02. Its ceiling therefore stays at 10 seconds, and only the measured
operation changes.

The [measurement and refusal rules](POC-ITERATION-SCOPE.md#measurement-and-refusal-rules)
stay, with these additions.

* The clock for LAT01 and LAT02 stops at the first correct response from the
  process named in the preview event for that edit. A process from an earlier
  edit or an unchanged response cannot stop it.
* An edit that does not compile must produce an actionable `PREVIEW_FAILED`
  within the preview ceiling and leave no listener. An edit that compiles but
  fails its proof must be rejected within the LAT03 ceiling.
* In each preview suite, time at least one save while the proof of the
  previous save is still running. Daily edits usually arrive then.
* Record the first preview of a session separately. It compiles the standard
  library and has no ceiling here.

## Rules for the preview

| ID | Rule |
|---|---|
| PV01 | **Label.** Every preview event says that the program is unverified, in text and in JSON. It names no run, proof, decision or checked executable. |
| PV02 | **No authority.** Nothing produced for a preview can become a proof input, receipt, cache entry, publication, `latest` run, test, mutation or report result. A preview cannot shorten or skip the proof. |
| PV03 | **Fixed tool and place.** Only the pinned SDK compiler builds a preview, with arguments chosen by the CLI. It runs in the isolated host that the checked service requires, on the same loopback address, in private operator storage. |
| PV04 | **Freshness.** An edit retires the running program before a new build starts. A failed build leaves no listener. A preview is never attributed to other source. |
| PV05 | **Proof follows.** Each preview is followed by the ordinary full proof of the same source. On success the checked executable replaces the preview at the same address. On failure the proof diagnostics are reported and the preview stays labelled as unverified. |

The label matters because upstream makes no promise here. The
[Rattle README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md)
says that it makes no guarantees for unproved builds and that even safe code
can corrupt memory. A preview can also show code that the proof then rejects.

## Open points

* **Which edits a preview may run.** The installed review gate accepts only
  edits that were approved in the package. The owner has been asked whether
  a preview may run any change in the project. Until the answer is recorded,
  a preview accepts exactly what the gate accepts.
* **Independent review.** This text changes the meaning of two release
  conditions. A reviewer other than its author still has to confirm it.
* **The proof limits are not met yet.** The signed R9 took 163 to 172 seconds
  for each reload in the [Hello exercise](DEVELOPER-ACCEPTANCE.md). Shorter
  proofs so far come from an unsigned engineering profile that an ordinary
  installation does not use. LAT01 to LAT04 keep blocking a release until a
  signed SDK passes them.

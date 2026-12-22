# Unverified preview for daily work, full proof for release

**P0 · Owner decision of 22 December 2026.** Daily edits run without a
proof, the way Rattle itself iterates. The full proof follows in the
background. It remains the only way to a checked executable, a publication
or a release. A preview may run any API, with or without a review. An
installed SDK works on an ordinary Linux machine. The
[decision record](reviews/preview-decision.md) keeps the questions, the
table and the answers.

## What this replaces

| Approved text | Change |
|---|---|
| [PRD](../Proven-PRD.md) §07.1, `proven dev` | The command may also run an unverified preview of the current source. "Latest checked ELF" and "Refuse mismatches" describe the checked executable. |
| [Developer scope](POC-DEVELOPER-SCOPE.md), `proven dev` | "Match the response to the new checked executable" applies to `STARTING` and `RELOADED`. Match a preview response to the unverified executable of the same edit. |
| [Iteration scope](POC-ITERATION-SCOPE.md), LAT01–LAT04 | The operations and ceilings below apply. A provisional result can stop the clock of LAT01 and LAT02 only. |
| [SDK scope](POC-SDK-SCOPE.md), SDK03 | The checked launch and its checks stay. A preview may appear before it. |
| [PRD](../Proven-PRD.md) §04.4, reference environment | The isolated machine stays the reference for CI, trials, measurements and approvals. PV07 lets people use an installed SDK on other machines too. |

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
| PV03 | **Fixed tool and place.** Only the pinned SDK compiler builds a preview, with arguments chosen by the CLI. It runs on the machine that the checked service requires, on the same loopback address, in private operator storage. |
| PV04 | **Freshness.** An edit retires the running program before a new build starts. A failed build leaves no listener. A preview is never attributed to other source. |
| PV05 | **Proof follows a reviewed source.** The preview of a source that the selected review covers is followed by the ordinary full proof of the same source. On success the checked executable replaces the preview at the same address. On failure the proof diagnostics are reported and the preview stays labelled as unverified. |
| PV06 | **No review, no proof.** An installed SDK previews any other source too. The event `UNREVIEWED` then ends its proof stage and names files that differ from the review. The project's own policy files serve to generate that preview. They authorize nothing else, and every strict command refuses the source. Under an operator's external grant a preview accepts only what the grant accepts. |
| PV07 | **Ordinary machines.** An installed SDK runs on any supported Linux x86-64-v3 machine, with or without a network. The server of a checked program and of a preview listens on loopback only. If a decision was taken on a machine with other interfaces, the replies and every report of that run say so, and the release adjudicator refuses the run. An operator's external grant still requires loopback as the only interface, measured at every decision. |

The label matters because upstream makes no promise here. The
[Rattle README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md)
says that it makes no guarantees for unproved builds and that even safe code
can corrupt memory. A preview can also show code that the proof then rejects.

## Open points

* **Independent acceptance.** Two technical reviews by agents other than the
  author read the code behind this scope and the new meaning of `isolated`.
  They ran nothing and accept no release condition. The independent acceptance
  of the first PoC is still open.
* **The proof limits are not met yet.** The signed R9 took 163 to 172 seconds
  for each reload in the [Hello exercise](DEVELOPER-ACCEPTANCE.md). Shorter
  proofs so far come from an unsigned engineering profile that an ordinary
  installation does not use. LAT01 to LAT04 keep blocking the acceptance of
  the PoC until a signed SDK passes them. Signed candidates may be published
  before that.

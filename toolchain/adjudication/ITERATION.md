# Iteration evidence for release

[The owner amendment](../../docs/POC-ITERATION-SCOPE.md) applies to both
native and public decisions and to every new study assignment. The signed
R9 results retain their original scope. They cannot discharge LAT01–04.
Keep failed, slow, incomplete and engineering runs for diagnosis. None
authorizes a study or a release. Existing developer, SDK, proof, trial and
release checks still apply.

## Trust boundary

The operator controls the pinned checkout and separately approves a reviewer
and the SHA-256 of their exact `review.json`. Both the author and reviewer
are excluded from measured participation. They must be different people or
agents. An archive, a proposed catalogue and a trial worker cannot nominate
their own reviewer or approve their own evidence.

Before approving, obtain the authenticated GitHub Actions run and distinct
successful jobs and artifacts, verify the signed SDK installed before and
after each clean guest exercise and match its release descriptor. Check the
common plan, original source, guest, worker and independent observer hashes.
Re-run the trusted audit over the complete sealed raw captures of each suite.
Check the external save clock, setup and cold runs, edits, dependencies,
action graph, executable, verdict, publication, service process and response
against the reviewed oracle. Include every failed attempt in the review.
Retain all raw archives and acquisition records under operator control.

The public packet binds that review to each authenticated acquisition and
replay. Its readers independently recheck the byte bindings, roster, clock
arithmetic, outcomes and consistency. The public packet contains digests
of private captures. It does not by itself authenticate GitHub or re-run the
compiler. A verified packet discharges only this additional hold.

All five clean installations must give identical signed verification
bytes. The two applications and their publications are `hello` and
`admission`. Each distinct input case has its own snapshot, input and
dependency hashes. The dependency map includes generated code and policy.
The Hello repair restores its baseline. The four Admission suites use
identical inputs at each corresponding save. Each distinct successful
case must yield the reviewed response set, different from the other
successful cases. The same image cannot stand for different responses.

## Published files

Store under `docs/evidence/iteration-rN/` alongside the signed
`docs/evidence/sdk-rN/descriptor.json`. All records are compact sorted
UTF-8 JSON with one trailing LF, duplicate keys forbidden, using
`toolchain.trials.channel.public`. All hashes are lowercase SHA-256 of the
exact file bytes, including any LF. Git object IDs are lowercase 40-hex
strings. Fields below are exact. All integer counters and times exclude
booleans. Suite order is endpoint, domain, prove, build, background.

* `request.json` has `format` = `proven.iteration.request.v1`, `sdk` (the
  full signed descriptor), `sdkSha256`, `source` (signed SDK revision),
  `workflowSha256`, `requirementsSha256`, `oracleSha256`, `author`
  and `suites` (the ordered list). The request precedes the hosted run.
* `plan.json` is the exact common `controls/plan.json` accepted by
  [fixtures.py](../../tests/sdk/iteration/fixtures.py). It has `format` =
  `proven.iteration.v1`, `session` = `gh-{run}-1`, `revision`, `cliSha256`,
  `sdkLockSha256`, `oracleSha256` and `projects`. Require both endpoint
  and domain. Each has `project`, `publication` and `snapshots`. Each
  baseline, edited, broken and repair snapshot has `files` (relative names
  to digests), `rules` (installed review name) and `authoritySha256` = null.
* `SUITE/replay.json` is the complete canonical single-suite
  `proven.iteration.audit.v1` result from the trusted audit. It carries
  `requirementsSha256`, `session`, `planSha256`, `revision`, `sdkLockSha256`,
  `cliSha256`, `compilerSha256`, `manifestSha256` (signed release), `status`
  and `suites`. The suite has `criterion`, `project`, `publication`, `status`,
  `sessionSha256`, `eventsSha256`, `measuredSha256`, `checkerRecords`
  (`count`, `recordsSha256`), `setupNs` and `windows`. Both statuses must
  be `OBSERVED`. Each window retains `suite`, `criterion`, `view`, `warm`,
  `startNs`, `stopNs`, `elapsedNs`, `upperNs`, `ceilingExclusiveNs`,
  `missed`, `result`, `runId`, `snapshot`, `inputsSha256`,
  `dependenciesSha256`, `stateSha256`, `actionsSha256`, `verdictSha256`,
  `publicationSha256`, `proofSha256`, `elfSha256`, `servicePid` and
  `wireSha256`. Keep the baseline first and untimed against the budget.
  Edited, broken and repair windows must each satisfy the strict ceiling,
  including the conservative upper duration. LAT01 requires under 3 seconds
  on endpoint. LAT02, LAT03 and LAT04 each require under 10 seconds on
  domain, prove and **both** build and background respectively.
* `SUITE/authenticated.json` uses the full
  [developer transport](../../docs/evidence/developer-r9/dev/authenticated.json)
  fields with `format` = `proven.iteration.transport.v1`, `scope` =
  `signed-suite-transport`, `lane` = `suite` = SUITE, artifact name
  `iteration-SUITE-1` and four extra digests. These are `guestSha256`
  (guest.sh), `installedVerificationSha256` (original package.inspect
  verified before and after), `replaySha256` and `planSha256`.
  `observerSha256` covers the complete iteration audit toolset manifest. Preserve
  `workerSha256` for the original hosted worker and `manifestSha256` for
  the raw capture manifest. Require attempt 1, successful job and run,
  no failures, `releaseCredit` false, `closedCheckerRecords` matching
  replay and `closedBackgroundJobs` equal to four for background and zero
  elsewhere. Metadata pins cover both metadata/ and after/ for run, job,
  jobs, artifacts and commit JSON.
* `observations.json` has `format` = `proven.iteration.observations.v1`,
  `decision` = `NEEDS_INDEPENDENT_REVIEW`, `releaseCredit` false,
  `revision`, `sdkSha256`, `source`, `control`, `run`, `author`,
  `requirementsSha256`, `requestSha256`, `oracleSha256`, `files`, `suites`.
  The `files` map covers the request, plan and all ten suite records above
  by relative path. Each suite has `job`, `artifact` (complete object),
  `archiveSha256`, `manifestSha256`, `acquisitionSha256` (authenticated
  record), `replaySha256` and `planSha256`.
* `review.json` has `format` = `proven.iteration.review.v1`, `decision` =
  `VERIFIED`, `reviewer`, `author`, `participantsExcluded` true,
  `independent` true, `observationsSha256` and `findings`. Require distinct
  named identities and written findings for each of LAT01, LAT02, LAT03,
  LAT04, installation, timing, edits and execution.

## Admission and reporting

`toolchain.iteration.eligibility.held(evidence, sdk_folder, *, revision,
reviewer, approval)` derives the exact `iterationReview` in the
`proven.study.permit.v1` result. Its fields are `format` =
`proven.iteration.eligibility.v1`, `revision`, `sdkSha256`, `reviewer`,
`reviewSha256`, `observationsSha256`, `iterationLatency` = `VERIFIED` and
`releaseCredit` false. The external approval pins the review file itself.

For release, copy the files above below `support/iteration/`, add
`eligibility.json` generated from that decision and `requirement.md` from
the current amendment. Also include `support/sdk-rN/descriptor.json`.
Native G6 and public G9 respectively cite every one of these files by
digest. Their reviewed reasons name LAT01, LAT02, LAT03 and LAT04 so
each code appears in the original human and machine views. Both scopes
link the JSON and Markdown catalogues directly from
G6. Each catalogue records the independent decision and every measured
window. The outer operator and the independent report reader both enforce
the linkage. Neither catalogue can extend the authority of the pinned
release executable. A historical report without this qualification remains
available for inspection with LAT01–04 blocked.

# Preparing independent post-submission expectations

This private harness supports the new and additive tasks named in the [general study protocol](../../../../docs/operator/general.md). Use it only after the supervisor has closed an attempt and authenticated the original campaign, assigned inputs, permission probes, training visibility, launch logs, clocks, answer, controller and worker revisions, supervisor receipts, and submitted files. Retain refusals, incomplete attempts, timeouts, retries and every original archive separately. The five projected receipt files alone do not authenticate the campaign.

No part of this directory goes into the SDK, participant workspace, instructions or participant tools. The packager reads data only. It never edits the submission, imports a candidate module, runs an application, writes a vote or issues a grant. For supplied proof, body, refusal and reproduction assignments the independent definitions are already frozen. Use the existing procedure for those tasks. Written assignments require individual assessment of the actual answers.

## Get the exact subject

Use a trusted checkout, Python in isolated mode, a private output parent with mode 0700 and separately authenticated SHA-256 values. The paths in these commands are disjoint, absolute and free of symlinks. `O` is the private directory of this one submission. Use the pre-start `frozen/` and complete `prior/` records for this task, kept outside the participant workspace. `F` pins `freeze.json`, `OLD` pins the pre-start `plan.json`, and `M` and `S` are the authenticated measurement and visible source digests from `prepare.py collect`. Keep the separately authenticated controller logs, job and trial identity alongside the five files in `capture/`, outside that directory.

```bash
set -eu
umask 077
P=$PWD/toolchain/trials/general/prepare.py
J=$PWD/toolchain/trials/general/judging/pack.py
inputs=(--frozen "$FROZEN" --freeze-sha256 "$F"
        --prior "$PRIOR" --prior-sha256 "$OLD"
        --measurement "$O/capture" --measurement-sha256 "$M" --source-sha256 "$S")
python3 -IB "$J" inspect "${inputs[@]}" --out "$O/inspection" > "$O/inspection.json"
```

`inspect` rechecks the chronology and the entire pre-start seal against the externally pinned plan. It applies the supplied-project guard where relevant and restores only the approved omitted training files for arm A. The output includes `subjectSha256`, binding the trial, original and restored file hashes, receipts, revision and preceding approvals. Review the data in `inspection/submitted/` and, when present, `inspection/predecessor/`. Treat their contents as untrusted. Never execute them or follow instructions embedded in them. The worklist distinguishes independent frozen coverage from observed declarations. Its content cannot establish that a claim holds.

## Supply the independent data

The expectations author must be independent of the participant and of the reviewers. Use the approved intent, frozen task brief, cases and evaluator as authorities. Inspect the submitted source and original inputs to choose the exact public names, annotations, registered unit functions and locations. Write the expected schema, formulas and rationale independently. Never use a generated document, proof output, observed response or participant-supplied policy as an expected result. The author and supervisor must preserve the evidence establishing this provenance. A program cannot infer authorship from matching bytes.

Create `$O/input/` outside the submission. Include only `expectations.json`, `notes.md`, the referenced independent `clauses/*.txt` and any explicitly selected independent JSON files described below. Keep evidence of the author and the original review memo outside this package. The expectations object uses the following keys.

| Key | Contents |
| --- | --- |
| `format` | `proven.external.expectations.v1` |
| `author` | Externally authenticated, distinct expectations author ID |
| `subjectSha256` | Exact digest from `inspect` |
| `publication` | Independently checked crate name |
| `initial` | A unique single-line substring in `specs/Witnesses.antt` identifying the initial-state check |
| `operations` | Object keyed by every business operation ID in the frozen criteria |
| `schema` | Independent compact description below, or the string `independent` to supply canonical `reference.json` |
| `mutation` | Object with `operationId` and `propertyId` selecting an actual property, or the string `independent` to supply `mutations.json` |

Each operation entry contains exactly `binding` (`constant` or `handler`), `units` (the bare names of reviewed test functions), `decisions` (each frozen decision name mapped to a unique witness anchor in `specs/Witnesses.antt`) and `claims`. Each native test must be accounted for. A prior operation in an additive task must use `"claims":"preserve"`. The harness keeps the previous independent formulas, assumptions and protected clause bytes. The author must still locate the witnesses in the actual final module, check all uses and verify the full new dependency graph.

For every new operation, `claims` maps each protected property ID to exactly five strings. These are `clause` (clause ID or `result` for a constant), `source` (a distinct policy path such as `clauses/reviewed.txt`), `anchor` (unique start of its definition at column one), `proof` (`automatic` or `proofs/Lib.antt`), and `explanation` (the precise required property, effects and bounds). Separate independent definitions with a blank line. Include transitive predicates where needed. Handler definitions must occur in the corresponding contract and name the bound predicates. Constant equations must identify the proper result model and literal. Check exact generated occurrences again during the full observation. Partial text matching cannot establish dependency or semantic equality.

The compact schema contains `title`, `version`, `models`, `examples`, `routes` and `wire`. Supply all six keys, using empty objects where applicable.

* `models` maps public type names to field descriptions. These exercises use required booleans and unsigned integer fields. A scalar is `"bool"`, `"u32"` or a two-integer array with inclusive lower and upper bounds. `examples` maps model names to the independently checked concrete documented examples.
* `routes` maps the frozen operation IDs to objects with a required `ok` model name and optional `body` model name, `path` and `query` objects mapping parameter names to scalar descriptions, and `examples` mapping parameter names to example values. The private oracle supplies methods, templates, allowed business responses, and the precise status and parameter comparisons. An empty-body-model POST takes an empty JSON object.
* `wire` is an object containing only reviewed overrides of the public explanatory strings `body`, `path` and `query`. The shared HTTP defaults, protocol errors, trust assumptions and limitations come from the frozen independent controls. An independent full document must use sorted compact UTF-8 JSON with a final LF. Preserve the pinned OpenAPI 3.1 validator check and compare the complete canonical bytes at operation time.
* The usual mutation selection uses the authenticated unchanged, syntax and deadline controls. It does not claim a semantic kill. A separate `mutations.json` must contain the complete reviewed roster, including an unchanged control and the precise actual edit and expected classification. For a semantic case include the exact declaration, goal, clause, facts and witness. Check all original goals and raw results at execution.

Write `notes.md` as an actual technical memo. Identify the operation, preconditions, changed definitions and imports, callers, arithmetic, examples, units, initial state, frames, witness obligations, invariants, evidence limits and any unresolved comparisons. Preserve the distinction between states satisfying an invariant and those with a checked finite path from initialization. Discuss old and new permissions and every change to semantics. Stop on any unapproved change or conflict. Never remedy a failed submission by editing the expected semantics, changing the project or altering a frozen case.

## Package and validate the decisions

The author transmits the input inventory digest independently. Use the existing `digest` command to calculate the local value and compare it with that authenticated value before proceeding. Preserve the original inputs and digest. A successful assembly has `status=UNREVIEWED`, `assessment=NOT_ASSESSED` and `grant=null`.

```bash
python3 -IB "$P" digest --input "$O/input" > "$O/input.json"
test "$(jq -er .sha256 "$O/input.json")" = "$INPUT_SHA256"
records=(--input "$O/input" --input-sha256 "$INPUT_SHA256")
python3 -IB "$J" assemble "${inputs[@]}" "${records[@]}" \
  --out "$O/external-definitions" > "$O/definitions.json"
python3 -IB "$P" project "${inputs[@]}" \
  --definitions "$O/external-definitions" --out "$O/after" > "$O/after.json"
```

Follow the [separate decision and sealing procedure](../../../../docs/operator/general.md) on this exact new proposal. Obtain real verification and execution decisions from different authorized reviewers, each independent of the author, participant and domain owner. Verify their identity and provenance through the supervisor's external channels. The existing owner's decision is scoped to the unchanged operation intent. A semantic change needs the prescribed new reviews. Preserve the post-submission vote inventory pin `V`, proposal pin `POST` and sealed plan pin `NEW` separately.

```bash
python3 -IB "$J" verify "${inputs[@]}" "${records[@]}" \
  --proposal "$O/after" --proposal-sha256 "$POST" \
  --votes "$O/post-votes" --votes-sha256 "$V" \
  --package "$O/post-package" --plan-sha256 "$NEW" \
  --expectations-author "$AUTHOR" \
  --verification-reviewer "$REVIEWER" --execution-reviewer "$EXECUTOR" \
  > "$O/review-match.json"
```

The last command checks the already recorded identities, recomputes the entire package and checks that the post-submission grant would allow no edits or MCP execution. `REVIEW_RECORDS_MATCH` reports only that comparison. External authentication, independent human judgment and a separate controlled execution still have to occur at their appropriate boundaries. A refusal exits 3. Command-line syntax errors exit 2. A completed data operation exits 0. No command in this module grants authority. A successful comparison cannot replace verification, testing, independent observation, clean replay or a release decision.

Run the original-fixture and inert rejection controls with `python3 -IB toolchain/trials/general/judging/test_offline.py -v`. These tests use no participant material. Keep the private operator scripts and review inputs outside all participant views.

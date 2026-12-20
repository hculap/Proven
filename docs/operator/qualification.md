# Installed operator qualification

The [operator contract](README.md) governs access. This qualification follows one selected **unsigned** assembly on a fresh GitHub-hosted runner. It checks SDK project admission and the separation between diagnostics and verified execution. It provides no release signature, trial decision, benchmark entry, external branch protection or approval of source semantics.

## What to review

The [owner's decision](../reviews/owner-decisions.md#expanded-operation-intent) and [original operation intent](../reviews/intent-v1.md#general-profile) cover the default greeting and a specific isolated edit. [The transcript](owner-intent.txt) preserves the literal decision and the target SHA-256. It authorizes no implementation. The [fixture review](../reviews/sdk-controls.md) covers the exact preimages and treatment of the edited greeting. These documents precede the review of any installed executable.

Both workflows consume an SDK whose artifact name, artifact ID, transport size and digest, source, assembly receipt, CLI, preparation program, lock, compiler, measurement tool and payload digests are recorded in `sdk.json`. The immutable targets live under `docs/operator/targets/<assembly-run-id>/`. One scoped grant belongs to each of two new projects.

| Profile | Subject | Permitted action |
| --- | --- | --- |
| `starter` | `/work/guest/hello`, exact installed `hello` | Create the original project, read it, verify its generated output, run the development check and full proof, identify the verified executable and independently observe GET /hello and GET /openapi.json |
| `draft` | `/work/guest/studio`, separate `greeting-draft` identity | Create a fresh starter, apply exactly the previously reviewed fixture edits, issue diagnostic access only, verify reads and run the development and OpenAPI checks |

The bounded draft scope lists exactly `policy/bindings.json`, `policy/documentation.json`, `specs/Contract.antt`, `specs/Witnesses.antt` and `tests/caller.rt`. The guest controller also compares all edited bytes against the installed edited baseline and the pinned [fixture](../../toolchain/cli/hello-control.json). It never applies the proof-hole control from the fixture. The installed default and its protected contracts stay unchanged. Neither grant permits MCP execution requests.

A technical reviewer checks the target source revision, exact project declarations, symbols, anchors, dependencies, expected observations and permission boundaries. The verification decision must address both the authoritative operation and what remains unproved. An execution reviewer separately checks package provenance, code allowed to run, authorities, process containment, closed fixture and negative controls. The latter decision is confined to this operator qualification. Each role records its independent rationale, material examined, remaining assumptions and limits. Neither review is inferred from upstream job success.

## Producing targets and recording decisions

Use an independently authenticated successful `distribution` job, even if its sibling jobs are still running. Verify the pinned revision, job outcome and the small measurement artifact's digest. Extract its `evidence/distribution/result.json` and `sdk.lock.json`. Supply the original GitHub artifact metadata for the matching `unsigned-sdk-<attempt>` archive. The draft step never downloads or executes the large archive.

```sh
python3 -IB toolchain/operator/freeze.py draft \
  --receipt "$OBSERVATIONS/result.json" --receipt-sha256 "$RECEIPT_SHA256" \
  --sdk-lock "$OBSERVATIONS/sdk.lock.json" --artifact "$ARTIFACT_METADATA" \
  --sdk-run "$SDK_RUN" --sdk-revision "$SDK_REVISION"
sha256sum "docs/operator/targets/$ASSEMBLY_RUN_ID/sdk.json"
```

Each profile receives its own `scope.json` and no grant. Keep these exact bytes available for independent review. Two separate reviewer-authored UTF-8 documents must then accompany each scope, `verification.txt` and `execution.txt`. Preserve original decisions and identity authentication outside the candidate. A reviewer who accepts must record the following keys, one `key=value` line per key, with the supporting review in the same file.

| Key | Required evidence |
| --- | --- |
| `role` | `verificationReviewer` in the verification document or `executionReviewer` in the execution document |
| `reviewer` | Identified reviewer distinct from the owner |
| `target` | Exact SHA-256 of this profile's `scope.json` |
| `sdk` | Exact raw assembly `result.json` SHA-256 |
| `fixture` | Exact `toolchain/cli/hello-control.json` SHA-256 |
| `reviewedAtNs` | Actual UTC Unix nanoseconds of the decision |
| `decision` | Only a genuine affirmative `APPROVE` decision can be bound |

Never convert a missing, ambiguous or dissenting opinion into approval. The operator validates the review provenance before invoking the next step. This step merely binds existing decisions into the Rust format, preserving the owner transcript, reviewer evidence and distinct targets. It refuses to overwrite an existing pin. Each later package or changed target needs a new review. Preserve predecessor records and revisions.

```sh
python3 -IB toolchain/operator/freeze.py bind \
  --run-id "$ASSEMBLY_RUN_ID" --sdk-sha256 "$TARGET_SDK_JSON_SHA256"
python3 -IB toolchain/operator/test_guards.py -v
python3 -IB tests/operator/test_offline.py -v
```

## Hosted execution and evidence

A protected push of the authenticated `toolchain/operator/qualification.json` on `feat/proven-native` selects [the workflow](../../.github/workflows/operator.yml). The outer operator controls this workflow revision and the review pin. Repository contents on their own cannot authenticate an actor or imply a required protected status check.

1. `fetch.py` checks the trusted repository, push actor, branch, revision, run, attempt and completed assembly job. It accepts only the pinned unexpired artifact. It verifies ZIP size and SHA-256 before extraction and rechecks the descriptor and exact receipt. Only this authenticated fetch step receives an ephemeral read token.
2. `controller.py` uses the independent install checks to verify the manifest, archive, bill of materials, SDK entries, measured operator, CLI and checker before launch. The package is installed into a fresh host directory. The trusted guest utility set includes the measured strace binary.
3. `guest.sh` creates separate mount, PID and network namespaces for each phase. Only loopback is configured. The SDK and controls are mounted read-only. The unprivileged process creates the original and separate development starter using the actual CLI. Subsequent phases see frozen source snapshots with separate writable output directories.
4. `tests/operator/observe.py` tests inspection, issuance, read-only checker observations, reuse, foreign paths, authorization replay, stale pins, forbidden actions and attempted local approval. Strace is confined to operator and read-only or refusal checks. Each refusal must occur before any child image runs. The production server remains untraced under A04.
5. The commands phase mounts each grant and its bundle read-only, exposing only private state for the trusted worker. It checks both snapshots. The draft cannot acquire a proof, a publication or strict rights. The starter proof and later read of its existing run must preserve the executable identity. The independent [action ledger](../../toolchain/install-checks/ledger.py) joins the checked action graph, executed actions, checker decision and ELF before the live phase receives permission to run that image.
6. The final guest independently measures the live process and listener, requests the original response and exact OpenAPI bytes, checks termination and remeasures the unchanged installation. `operator-<attempt>/operator.tar.zst` preserves the control inventory, upstream record, SDK manifest, grant files, commands, check and proof runs, raw requests, replies and failure logs. File checksums cover the recorded files. Temporary directories and user and build caches are excluded. Compare `evidence/result.json`, `proof.json`, `issue/*/summary.json` and `live/` against the original inputs and authenticated decisions. `OBSERVED` applies only to this qualification.

## Adapting the admission boundary to measured trials

This rehearsal never counts as a trial. Keep resolution of approval, package assembly and verifier review outside the timed interaction. Never supply the participant an answer, development history or hidden evaluator data.

* **T13** requires a separate frozen successful base, exact externally authorized overlay, newly reviewed write slots and the independent predicates, observations, tests and expected schema from §11.1. The ordinary extension grant accepts an exact known baseline. The measured participant authors new protected text, whose bytes cannot be approved in advance. A separately reviewed T13-only projector must check every preserved byte and each allowed insertion against the frozen shape and issue a distinct immutable snapshot. The external operator binds the pre-start review, input and projection hashes. Static inspection may cross-check metadata without granting any rights. Ordinary grants cannot adopt an unrecognized protected definition or imply its equivalence. After the trial, an independent reviewer must check the actual predicate or native equivalence proof, predecessor and every new obligation, recorded edits, source closure, test and executable identities and attempt budget. Any additional semantic choice needs the prescribed owner and verification reviews. A new review cannot retroactively repair an unauthorized measurement.
* **G7** requires its own independent scope, reviewed public brief and isolation. A sealed development-only scope can support bounded diagnostics for an author-created general project. At submission the complete projected program, authorized assumptions, old and new operations, bindings, exact clauses, witnesses and independent expectations need a separate technical and execution review against the agreed intent. Only a separately frozen full project package can authorize normal verification. Its predecessor and insertion proofs still have to run. The two starter observations here cannot satisfy that application experiment.
* **T14** reuses the measured submitted diff, external approvals, policy and package identity from a second clean checkout. Preserve the frozen review bytes and project paths when required for identity, with new physical namespaces, run IDs and logs. No model is called. Compare the deterministic artifacts, full decisions and executable digests separately from the original observations.

A final static review can use the owner's intent, independent technical decisions on the exact formula and dependencies, the frozen scope and execution authorization, the submitted diff and immutable snapshot records, explicit assumption and witness reviews and any required separate approvals for changes in meaning. A prior general review, lexical source scan, manifest digest or diagnostic-only grant cannot close any missing review or execution requirement.

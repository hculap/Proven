# Preparing a project grant with an installed SDK

`proven-prepare` is a separate Rust program for the trusted operator. It checks files, generates the proposed application in memory, and optionally writes a grant. It starts no compiler, checker, interpreter, server or network request. A successful issuance grants permission for specific inputs. It provides no verification result. Ordinary users run the SDK CLI without Python.

## Isolation and identity

The operator authenticates the SDK, both executables, the reviewers, their original evidence and the review digest outside the candidate. A hash establishes byte equality. It cannot establish a person's identity, an authorization or permission to change semantics.

Use a dedicated offline Linux x86-64-v3 guest with loopback only. Run as an unprivileged user. Mount the SDK and reviewed inputs read-only. Present the project through a frozen direct snapshot. No agent process can write to or inspect the operator's state. Use an operator-owned parent with mode 0700 for issuances. Keep application output separate from submitted source and refuse aliases, links, special files, executable sources and unreviewed changes. Never source project environment files. The operator owns the process environment and determines which commands reach the CLI. This remains necessary even when MCP has no execution capabilities.

The checker allows a stage other than display only with `isolated` equal to 1. The controller sends 1 when the machine satisfies the selected review. Under an external grant that means a supported processor and loopback only, as described here. The controller measures both again at every decision. The review of an installed SDK also accepts a supported machine with other network interfaces. The tools are told to download nothing, and a checked program listens only on `127.0.0.1`. Bazel can cut a build step off from the network only where the machine allows namespaces to ordinary programs.

The value alone is therefore no evidence that a machine had no network. The replies of commands on such a machine name it under their limitations. So does every report of a run in which such a machine took a decision, wherever the report is written. Preview events do not repeat it. The release adjudicator refuses such a run.

A practical layout follows.

```text
/sdk/bin/proven
/sdk/bin/proven-prepare
/sdk/sdk.lock.json
/sdk/share/
/work/guest/<project>/
/work/operator/scope/scope.json
/work/operator/scope/bundle/     only for new and extension packages
/work/operator/review/review.json
/work/operator/review/           separate review documents
/work/operator/issued/           per-snapshot output
/work/operator/observations/     fresh log directories
```

The trusted operator supplies real absolute, normalized, disjoint paths. Concurrent writers, shared execution accounts, links into an agent workspace, imported candidate caches and mutable package directories violate the assumptions. The operator must enforce resource and process limits. The Rust scanner performs additional conservative checks on edited Rattle and AnTT sources. It does not certify arbitrary source safety or replace an independent static review.

## Scope

Each kind uses `proven.scope.v1` in UTF-8 JSON. Objects reject unknown and duplicate fields. SHA-256 values are lowercase hexadecimal over exact file bytes. All members below are required.

| Field | Meaning |
| --- | --- |
| `format` | `proven.scope.v1` |
| `id`, `project`, `profile` | External scope identifier, application identity and review profile |
| `kind` | `installed`, `development`, `new` or `extension` |
| `rules` | An installed registry entry, or `reviews/<id>.json` for other kinds |
| `sdkLockSha256`, `cliSha256` | Independently authenticated installed SDK manifest and CLI |
| `intentSha256` | Exact operation-intent document covered by the owner decision |
| `files` | Map of every relative supplement path to its SHA-256, or an empty object for installed and development |
| `mcp` | Explicit execution tool names drawn from `check`, `prove`, `test` and `mutate`. An empty array grants read access only |
| `timeoutSeconds` | Positive bounded per-command time limit |
| `editable` | Reviewed subset of the profile's allowed edits, or bounded starter selectors for development |

Identifiers begin with an ASCII letter or digit and use ASCII letters, digits, dot, underscore and hyphen. The installed registry supplies its own immutable image, source revision, policy paths and starter. The operator remeasures the SDK and pins the checker, its binding and the framework theorem. A new project must use an identity distinct from installed projects.

* **Installed** uses the SDK's registry and frozen baseline. The operator can narrow the permitted implementation edits. `proven describe` reports the underlying project's writable paths. The narrower external scope and the exact issued source inventory control admission.
* **Development** is only for a newly authored `general-v1` project relative to the installed starter. A technical reviewer must freeze a bounded input policy before use. The operator can select any subset of `api.toml`, `policy/catalogue.json`, `policy/bindings.json`, `policy/documentation.json`, `policy/unit.json`, `specs/Imports.antt`, `specs/Models.antt`, `specs/Contract.antt`, `specs/Preservation.antt`, `specs/Witnesses.antt`, `proofs/Lib.antt`, `tests/caller.rt`, `state/*.rt` and `bodies/*.rt`. File globs here cover single module names only. Changed bodies and initializers must be bound to the current declaration. The operator locates concrete generated clauses, records only proposed assumptions, and supplies a diagnostic schema plus empty test and mutation rosters. These derived materials carry no independent acceptance credit. The host checks `developmentOnly` and permits only `describe`, `contracts`, `goals`, `explain`, `check` and `openapi` without `--check`. MCP may request at most `check` in addition to authorized reads. There is no proof, program launch, mutation run, strict report or deployment path using this grant.
* **New** requires an independently reviewed project package. Its complete immutable inputs extend the installed share. Paths cannot replace installed files or add to another project's example directory.
* **Extension** additionally requires predecessor snapshots and the precise list of added operations. Static generation must identify exactly these insertions. Preserve earlier declaration, contract and behavior specifications. The later proof and acceptance process still has to establish the required extension theorem and behavior. Use separate grant identities, sandboxes, run records and reviewers for each measured experiment. A development scope cannot amend an approved project or take the place of the T13 trial.

New and extended packages supply one closed `bundle`. Model the record structure on the installed `reviews/`, `claims/`, `clauses/`, `references/`, `checks/` and `mutations/` data, plus a separate approved `examples/<name>/` baseline and any external predecessor roots. The published crate name must match the project declaration. Reviewed policy contains `project`, `profile`, `baseline`, `publication`, `reference`, `claims`, `tests`, `mutations`, `writable`, `required`, `b15` set to false, `operator` set to null, and optional aligned `parents` and `added` arrays. The standalone roster has sorted keys above 1000, one unit test, one mutation aggregate and one or more HTTP cases with exact observations. Provide independent tests, positive control, approved mutations, clause anchors, assumptions and expected OpenAPI bytes before issuance. No injected scripts, CI authorities or self-generated acceptance oracles belong here. B15 uses its own protected controller.

Prepare the scope using a trusted writer, or use the repository-only independent inventory utility below in the offline qualification guest. It writes one unreviewed proposal in a fresh directory. It cannot write a review. For a supplement populate `scope/bundle/` first. Repeated `--editable` and `--mcp` flags record explicit selections.

```sh
umask 077
python3 -IB tests/operator/scope.py \
  --sdk /sdk --scope /work/operator/scope \
  --sdk-lock-sha256 "$SDK_LOCK_SHA256" --cli-sha256 "$CLI_SHA256" \
  --intent-sha256 "$INTENT_SHA256" --kind installed --id hello-read \
  --project hello --profile general-v1 --rules reviews/hello.json \
  --timeout-seconds 300
/sdk/bin/proven-prepare inspect \
  --sdk /sdk --scope /work/operator/scope --app /work/guest/hello --json
```

## Review, issuance and reuse

The review directory contains exactly `review.json` and three independently traceable evidence files. The header has `format` equal to `proven.review.v1`, `scopeSha256` over the raw scope document, `projectPath`, `reviewedAtNs` and `frozenAtNs` as Unix nanoseconds, `trialStartNs` as an optional prespecified trial boundary or null, `changes`, `domainOwner`, `verificationReviewer` and `executionReviewer`. Review must precede or coincide with freeze. When measured, freeze must strictly precede the trial boundary, which cannot lie in the future at issuance. The experiment controller independently preserves actual start and end times. No review may be retroactively backdated.

Each role is a record with `reviewer`, relative `evidence` name and its `sha256`. Domain and verification identities differ. Each pinned UTF-8 document contains one complete line each for `role=`, `reviewer=`, `target=` and `decision=`. Pin distinct evidence files. The owner document preserves the exact original wording in `statement=`, uses `INTENT_ONLY` and targets `intentSha256`. Each technical document targets `scopeSha256` and requires a genuine `APPROVE` decision. Keep the underlying review and its provenance. A prior owner decision about operation intent conveys no approval of any implementation or scope expansion.

Use `changes` equal to `exact` for an untouched baseline or explicitly reviewed installed variant. With `bounded` an independently reviewed execution policy may authorize reviewed implementation selectors. For ordinary projects these are exact handler paths, ordinary proofs excluding `Impls.antt` and additional tests allowed by the underlying profile. Every invocation still measures the exact submitted files. Reviewing the policy cannot authorize a change outside those boundaries. A measured session using preauthorization must freeze its review and allowed actions before start. Do not give the participant the review tree, test answers or a solution. The experiment controller must preserve its separate authorization, timing, budget, transcript and isolation rules.

```sh
/sdk/bin/proven-prepare issue \
  --sdk /sdk --scope /work/operator/scope --app /work/guest/hello \
  --review /work/operator/review --review-sha256 "$REVIEW_SHA256" \
  --out /work/operator/issued/hello --json
```

The output decision `ISSUED` names the absolute `authority.json`, its SHA-256, source identity and reuse status. The bundle records the operator executable, scope, intent and review digests in `operator/issuance.json`. The digest file is written last. The trusted worker verifies the returned identities and supplies only `PROVEN_AUTHORITY` and `PROVEN_AUTHORITY_SHA256` as authority settings to the installed CLI. An agent request cannot set them. Keep the grant files and merged bundle immutable. Only the trusted worker writes `private/`.

Repeat exactly the same invocation for an existing reviewed snapshot. It validates the controls without deleting or replacing private history. Supply the original run ID for subsequent commands on those same inputs. A different source, SDK, scope or review requires a fresh issuance path and new evidence. Preserve any incomplete directory for diagnosis. Never use a partial issuance or infer proof status from a grant.

The operator always emits a structured response except for plain help. Exit 0 means the requested inspection or issuance succeeded. Exit 2 reports incorrect usage, 3 a policy rejection and 6 a host failure. Project diagnostics retain their native classification. `inspect` grants no access and never records a reviewer decision.

## Verification

Run the structural controls in the development toolchain. The static suite cannot establish a hosted acceptance result.

```sh
out/input/rust/dev cargo test --locked --offline --bin proven-prepare
python3 -IB tests/operator/test_offline.py -v
```

For installed qualification reserve a fresh output and evidence directory name under existing private parents. Use an authenticated review and a clean, offline, non-root x86-64-v3 guest with measured strace. The independent observer verifies the CLI and checker on read-only commands. It tests stale digests, unauthorized scope and source edits, overlap and cross-project replay. It checks that previous private history survives identical reissuance. It launches no HTTP candidate and provides no business proof.

```sh
python3 -IB tests/operator/observe.py \
  --sdk /sdk --operator /sdk/bin/proven-prepare \
  --operator-sha256 "$OPERATOR_SHA256" --strace-sha256 "$STRACE_SHA256" \
  --scope /work/operator/scope --review /work/operator/review \
  --review-sha256 "$REVIEW_SHA256" --app /work/guest/hello \
  --out /work/operator/issued/hello --evidence /work/operator/observations/hello
```

Retain the complete observation directory, reviewed inputs, exact SDK manifest, executable identities and protected worker records. The observer writes raw logs, invocation data, process traces, checker challenges, measured file inventories and `summary.json`. A failure retains its partial logs and traceback. An observation does not configure a required CI check or grant release approval.

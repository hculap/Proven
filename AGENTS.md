# Working on Proven

Read [the PRD](Proven-PRD.md), [backlog](Proven-Backlog.yaml) and approved [SDK](docs/POC-SDK-SCOPE.md), [agent](docs/POC-AGENT-SCOPE.md) and [trust](docs/POC-TRUST-SCOPE.md) additions. The [live ledger](docs/REQUIREMENTS-MATRIX.md) and [implementation status](docs/IMPLEMENTATION-STATUS.md) distinguish observed evidence from requirements. The original backlog retains its intake state.

Use the [portable procedure](skills/proven-endpoint/SKILL.md), [project instructions](APPLICATION.md), [example and glossary](docs/INVENTORY.md) and [troubleshooting guide](skills/proven-endpoint/references/diagnostics.md). Read the Rattle and AnTT skills under `skills/` in the pinned separate upstream checkout for language work. Do not copy measured-task solutions into agent materials.

Use only reviewed inputs in isolated, measured Linux x86-64-v3 guests with AVX2, synthetic data and loopback. Keep the upstream checkout intact. No secrets, real traffic or untrusted caches. Stop compiler-dependent work if bootstrap fails. Require native TCP, the verified program, deliberate faulty control and proof-to-program binding before extending the framework. See [§04.4](Proven-PRD.md#044-m0-experiment-and-stop-conditions) and [§08.1](Proven-PRD.md#081-generator-module-organization-and-fallback).

Review contributions statically before running scripts or the verifier. Compare against a trusted revision outside the submitted branch. Only an external permission grant authorizes edits. Keep specifications and transitive imports, lemmas, implementation axioms, types, ghost models, clauses, bindings, generator, build rules, CI, expectations and mutants protected. Never weaken a guarantee or add assumptions. Report any conflict with the obligation, minimal witness and impact. Changes of meaning require separate domain-owner and verification reviews.

Retain both report views, run IDs, source and binary digests, command logs, proof and publication actions, tests and mutations. Repeat affected stages after changes. Record blockers and continue independent work. Never count development checks as verdicts or promote HTTP observations to formal claims.

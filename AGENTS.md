# Working on Proven

Read [Proven-PRD.md](./Proven-PRD.md) for requirements and [Proven-Backlog.yaml](./Proven-Backlog.yaml) for task status and `depends_on`. The project is `NOT_RUN`. The CLI and repository layout in the PRD are plans.

## First steps

- **[B01](./Proven-Backlog.yaml)** — Reproduce the pinned toolchain on an isolated Linux x86-64-v3 host with AVX2. Save the bootstrap script, host details, versions, log and compiler digest. Stop compiler-dependent work if bootstrap fails ([PRD §04.4](./Proven-PRD.md#044-m0-experiment-and-stop-conditions)).
- **[B02](./Proven-Backlog.yaml)** — After B01, run the upstream socket and TCP tests. Check that a minimal Rattle server without FFI handles two successive connections and a timeout ([PRD §04.4](./Proven-PRD.md#044-m0-experiment-and-stop-conditions)).
- **[B03](./Proven-Backlog.yaml)** — Also after B01, independently of B02, build a correct function and a deliberately faulty version. Save both logs, the action graph and the exact rejected clause ([PRD §04.4](./Proven-PRD.md#044-m0-experiment-and-stop-conditions)).
- Record `native`, `bridge` or `stop`. A local bridge requires a confirmed native TCP blocker under [PRD §08.1](./Proven-PRD.md#081-generator-module-organization-and-fallback) and can earn at most `PARTIAL`.
- B03 unlocks [B04 → B05 → B06](./Proven-Backlog.yaml) in the next milestone. Agree on the stock transition, prove reservation and lookup, then test the balance rule with `M-EXACT`. Before starting the generator, connect the proof to a program that calls the state-changing operation ([PRD §C.1](./Proven-PRD.md#c1-starting-implementation-and-assessing-results)).

Use loopback only. Keep secrets, real data, external traffic and untrusted caches out of tests. Review untrusted contributions statically before running any scripts or verifier ([PRD §06](./Proven-PRD.md#06-nonfunctional-requirements) and [§15.2](./Proven-PRD.md#152-ci-and-strict-mode-enforcement)).

## Protect the specification

Follow [PRD §11](./Proven-PRD.md#11-agent-workflow-and-specification-protection). Check the active policy and write permissions. Record the input domain, effects, boundaries and an example of each decision.

- After baseline approval, application agents may edit handler bodies, ordinary proof files and additional tests.
- Compare against a trusted revision outside the working branch. Protect specifications and imports, `lemmas/`, `proofs/Impls.antt`, the `Impls/` subtree, types, ghost models, clauses, route bindings, generator, build rules, CI, test expectations and mutants.
- Never strengthen preconditions, weaken guarantees or add axioms to pass a check. If a rule conflicts with an example or needs a new assumption, stop that task. Report the obligation ID, smallest counterexample and impact. Changing semantics requires separate reviews by the domain owner and verification reviewer.

## Report evidence

Once the CLI exists, use `proven check` for diagnostics. Run `proven prove --strict`, `proven test`, `proven mutate` and `proven report --strict` on the same inputs. Keep the run ID, executable digest and raw logs. Repeat affected steps after any input change. If blocked, record the command, input, error and affected tasks, then continue independent work ([PRD §11](./Proven-PRD.md#11-agent-workflow-and-specification-protection), [§14.1](./Proven-PRD.md#141-end-to-end-workflow) and [§C](./Proven-PRD.md#c-report-contract-and-agent-data)).

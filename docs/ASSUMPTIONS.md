# What a Proven verdict depends on

The [PRD §10](../Proven-PRD.md#10-trusted-computing-base-and-limits)
identifies six owners. These are responsibilities for reviewing evidence.
Nothing here certifies an individual run. Each report needs its own revision,
observations, assumptions, and links to the underlying files. The references
below use Rattle commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`.
Check them in the complete upstream checkout using
[`premises.sha256`](../toolchain/premises.sha256).

## A01 · Domain reviewer

The [owner's decision](reviews/owner-decisions.md) records the meaning of
the two natural stock fields, input ranges, effects, receipts and logical
dependencies for the base application. A true theorem about a different
relation would give no assurance about that intent. Compare the protected
formula, imports, types, cases, witnesses and substitution tests at the
reviewed revision. Extending the relation requires its own approved overlay.

## A02 · Toolchain owner

Trust the AnTT kernel, elaborator, evaluator, libraries, integration,
interfaces, cache behavior, and identity of dependencies. The Rattle front
end selects definitions and translates macros, types, constants, dialects,
contracts and source to MIR. Trust that translation, the meaning of MIR,
the logic, proof statements and contract interpretation. AnTT checks proofs
the prover constructs. How the tool and command line choose and associate
the checked statements with a program remains trusted.

Recheck the [upstream threat model][tcb] and actual axiom declarations.
Review proof input closures, library proof interfaces and the exact named
exclusions in the pinned rules. The [action auditor](../toolchain/actions.py)
pins the command grammar. A library theorem can still rely on an interface
that the final verdict must resolve. A successful partial build gives no
whole-program assurance. Never infer absence of axioms from one optional
file or from the exclusion list. Preserve symlink targets in upstream.
The cache assumes correct identity and integrity checks.

## A03 · Build and CI owners

Trust the [bootstrap's inputs and joins][boot], Rust, Cargo, musl, GCC,
linker, system utilities, the actual compiler, Bazel and its rules, host,
build isolation and evidence storage. Foreign routines used **in building
the compiler** and the unverified parts of compiler self-hosting are part
of this assumption. A self-host directory comparison checks consistency.
It cannot prove correspondence of the running compiler to its source.
Application FFI is forbidden.

Use [the build guide](../toolchain/README.md) to record the image,
versions, dependencies, exact scripts, checkpoints and stage comparison.
A checkpoint adds reliance on the producing job, its hash, its transfer
and the reference's resume rules. Authenticate its origin and verify its
contents. Require clean inputs and no untrusted cache. Prohibit prechecked
substitution. Require executed theorem, validation, verdict and publication
actions with matching edges, and check the published and live ELF hashes.
An action graph describes proposed actions. Even ordinary mode can reuse
artifacts. A cached result cannot establish an execution.

## A04 · Machine operator

The [backend refinement theorem][theorem] is conditional on a fault-free
verified MIR and foreign-free program. Its relationship between fair runs
and calls on the modeled machine leaves the effects in the real world to
the environment. The full [backend conditions][details], [chip claim][chip]
and [Linux claim][linux] apply. In particular assume the following.

* Correct CPU, hypervisor, memory and kernel models, x86-64-v3 with AVX
  enabled and no unrequested processor extension. Assume correspondence
  between the tested and AnTT models. The kernel must act as Linux 6.18
  intends. The upstream claim records known gaps and certifies no particular
  release. Record the actual kernel even when its major version differs.
* The executable stays readable, immutable and pageable. No debugger,
  uprobe, tracer, outside memory modification, special file giving access
  to process memory or external stack-limit change. Assume the mapping,
  allocation, first stack, descriptor, signal and restart conditions in
  the cited model. The justification for the exact L20 condition includes
  a step outside the machine checks.
* The review of an installed SDK also accepts a machine with other network
  interfaces, users and programs. Assume that none of them changes the SDK,
  the private home, the project or the running process. The program of an
  unverified preview is one of them. Assume too that no build step uses the
  network. Bazel can prevent that only where the machine allows namespaces
  to ordinary programs. The replies and reports of such a machine name this
  limitation.
* The host permits the required system calls, including restarts and
  runtime calls. File descriptors 0 through 2 start open. SIGPIPE starts
  unblocked and the runtime ignores it. No unexpected pending signal,
  terminal event, filter interference or resource-limit signal. Keep
  untrusted filesystems and devices away from the test.
* Assume sufficient resources, scheduling fairness, expiration of timed
  waits and the specified clock behavior. RDTSC is enabled. If present,
  the vDSO clock routine acts like the syscall and uses at most 4,088 bytes
  of caller stack ([backend conditions][details]). Linux can refuse
  allocation and a resource overflow can abort a verified program.

The [host probe](../toolchain/host.sh) and [OS checks](../toolchain/m0/preflight.py)
measure processor capabilities, resource limits, kernel, namespace,
signals and selected calls. The [launch observer](../tests/wire/launch.py)
records the inherited signal mask and samples the actual server process
after it starts listening. The test harness checks standard descriptors,
thread count, tracer status, scheduling and SIGPIPE handling. A sample
cannot rule out transient changes, prove that all system calls match the
model, or establish fairness.

## A05 · Framework owner

Trust selection of operations and claims, generated code, policy,
diagnostic classification and attribution. Compare with an external
trusted revision, an independently authored binding and input corpus,
regeneration, controlled substitutions and matched proof failures.
Changing the trust root requires review. A failed build alone says
nothing about which claim would reject the edit.

## A06 · Service operator

Model steps assume that the service supplies the right candidate, calls
the selected action, makes the specified single assignment and then uses
the returned fields. Test the actual HTTP bytes, socket behavior,
timeouts, assignment boundary, history, restarts and live identity.
Entry instrumentation and pressure tests use separate executable
identities. They cannot establish production byte correctness by proof.
A bridge would add another trusted adapter and a separate transport
classification.

This PoC is loopback-only. It offers no authentication or tenant isolation.
It establishes no availability, timing, resource, response-delivery,
concurrency, crash-durability or hostile-code resistance guarantee.
Never run an unreviewed submission in a trusted environment.

[tcb]: https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL_DETAILS.md#what-is-trusted
[boot]: https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/bootstrap/BACKEND.md#what-is-trusted
[theorem]: https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/compiler/backend/refinement/README.md#the-theorem
[details]: https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/compiler/backend/refinement/DETAILS.md#what-is-assumed
[chip]: https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/x86-model/x86/docs/CLAIM.md
[linux]: https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/x86-model/x86-user/docs/CLAIM.md

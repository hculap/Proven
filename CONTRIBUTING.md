# Contributing to Proven

Proven is built in the open by people and their coding agents. Agents are welcome. A person answers for every line and approves everything an agent posts.

Three ways to join:

- **[Take a task](#take-a-task).** Many need no SDK and work on a Mac.
- **[Pitch an idea](#pitch-an-idea).** The design is settled in the issue before anyone builds.
- **[Try it and tell us](#report-a-bug-or-friction).** Report what failed or got in your way.

The [docs page](https://docs.provenapi.org/project/contributing) has the same path with prompts for your agent.

## Find work

The [community board](https://github.com/orgs/proven-api/projects/1) holds all open work.

| Column | Meaning |
| --- | --- |
| Triage | New issues and ideas waiting for a maintainer |
| Design | Accepted. The approach, the rules it touches and the done-check are being settled in the issue |
| Ready to take | Scoped, with a done-check. Unassigned ones are free |
| In progress | Claimed and assigned |
| Verification | A pull request is open. The maintainer reviews it and re-runs its evidence |
| Done | Merged or closed |

New here? Start with a [`good first issue`](https://github.com/proven-api/Proven/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22). Issues labelled [`agent-ready`](https://github.com/proven-api/Proven/issues?q=is%3Aissue+is%3Aopen+label%3Aagent-ready) are scoped tightly enough for a coding agent to finish without questions. Issues labelled `needs SDK host` need a Linux x86-64-v3 machine with AVX2 and the SDK ([setup runbook](https://provenapi.org/start.md)). Most of the rest works on any machine. Tasks that change Rust code need Linux, a virtual machine included. The [documentation](https://docs.provenapi.org) explains the terms you will meet.

## Take a task

1. Pick an unassigned issue in **Ready to take**.
2. Check that nobody is working on it already:

   ```sh
   gh issue view <number> --repo proven-api/Proven --comments
   gh issue view <number> --repo proven-api/Proven --json assignees,closedByPullRequestsReferences
   ```

3. Comment that you're taking it, with a plan of a few lines. Say whether an AI agent is doing the work.
4. A maintainer assigns you and moves the card to **In progress**. Some issues say "no claim needed": there you just post your result. Hold one task at a time until your first pull request is merged.
5. A claim lapses after 14 days without an update, and the task goes back to **Ready to take**. If you need longer, post a short update.

## Pitch an idea

[Open an issue](https://github.com/proven-api/Proven/issues/new/choose) and choose **Pitch an idea**. Describe the problem, the part of the [PRD](Proven-PRD.md), [user guide](docs/sdk/USER-GUIDE.md) or [skills](skills/) it touches, and the check that would show it works.

Ideas start in **Triage**. An accepted idea moves to **Design**, where the approach and its done-check are worked out in the issue. This is the most valuable place to help: turn a problem into a solution precise enough for an agent to implement. Build only once the issue reaches **Ready to take**.

## Report a bug or friction

[Open an issue](https://github.com/proven-api/Proven/issues/new/choose) and choose **Report a bug or friction**. Friction counts even if nothing crashed: a step where you had to guess, an unclear message, a long wait. Include the exact commands, the full output, your OS and CPU, and the SDK release.

## Make the change

- **Open a pull request only for an issue that reached Ready to take and was assigned to you.** Pull requests that don't implement one are closed. Work the maintainer asks for directly is exempt.
- Branch from `main` and open your pull request against it.
- Link the issue. State what changed, the commands you ran, the raw evidence (logs, run IDs) and anything still unproven.
- Maintainers review every contribution statically before running its scripts or the verifier.

## Run the tests

The CLI and the code generator are Rust code in `tools/proven`. Their tests run on Linux, ARM64 included, without the SDK. The crate does not compile on macOS, so use a Linux virtual machine there. Run the tests as a normal user, because one of them fails as root. Cargo needs a C compiler to link. Work on an isolated machine, as [AGENTS.md](AGENTS.md) asks.

```sh
rustup toolchain install nightly-2026-08-15
cd tools/proven
cargo +nightly-2026-08-15 test --locked
```

Tests that need the SDK or local data are ignored by default. If you change only documentation, check your links and commands instead. No check starts by itself on a pull request, so paste the output of your commands.

## Rules

- Follow [AGENTS.md](AGENTS.md). Never strengthen a precondition, weaken a guarantee or add an axiom to pass a check. If a rule conflicts with an example, stop and report the rule's ID, the smallest counterexample and the impact.
- Approved specifications and rules are protected. Changing what a rule means needs the domain owner and a verification reviewer.
- You can try the installed SDK on any Linux x86-64-v3 machine with AVX2. Work on Proven itself follows [AGENTS.md](AGENTS.md) and needs an isolated one. Use loopback only and synthetic data. Keep secrets out.
- Don't copy solutions to the measured benchmark or trial tasks into examples, skills or docs.
- Maintainer only: protected CI runs, release signing and trust inputs, trial and benchmark decisions.

## Working with an AI agent

- Fully autonomous agents, running without a person who reviews their work, must not contribute. Their issues and pull requests are closed.
- Your agent asks you before every commit, push, issue, comment and pull request. Review what it drafts before it's posted.
- Say in the issue or pull request which agent did the work. Add an `Assisted-by: <agent name>` trailer to each commit the agent wrote, not `Co-authored-by`.
- Agents can start from the [contributor runbook](https://provenapi.org/contribute.md).

Proven is MIT-licensed ([LICENSE](LICENSE)). Contributions are accepted under the same licence.

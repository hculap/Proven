# Contributing to Proven

Proven is built in the open by people and their coding agents. Agents are welcome. A person approves everything an agent posts.

## Find work

The [community board](https://github.com/users/hculap/projects/20) holds all open work.

| Column | Meaning |
| --- | --- |
| Triage | New issues and ideas waiting for a maintainer |
| Ready to take | Scoped tasks with a done-check. Unassigned ones are free |
| In progress | Claimed and assigned |
| In review | A pull request is open |
| Done | Merged or closed |

New here? Start with a [`good first issue`](https://github.com/hculap/Proven/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22). Issues labelled `needs SDK host` need a Linux x86-64-v3 machine with AVX2 and the SDK ([setup runbook](https://proven-framework.netlify.app/start.md)). Everything else works on any machine.

## Take a task

1. Pick an unassigned issue in **Ready to take**.
2. Comment that you're taking it, with a plan of a few lines. Say whether an AI agent is doing the work.
3. A maintainer assigns you and moves the card to **In progress**. Hold one task at a time until your first pull request is merged.
4. A claim lapses after 14 days without an update, and the task goes back to **Ready to take**. If you need longer, post a short update.

## Pitch an idea

[Open an issue](https://github.com/hculap/Proven/issues/new/choose) and choose **Pitch an idea**. Describe the problem, the part of the [PRD](Proven-PRD.md), [user guide](docs/sdk/USER-GUIDE.md) or [skills](skills/) it touches, and the check that would show it works. Ideas start in **Triage**. Wait until a maintainer moves yours to **Ready to take** before you build it.

## Report a bug or friction

Choose **Report a bug or friction**. Include the exact commands, the full output, your OS and CPU, and the SDK release.

## Make the change

- All current work lives on [`feat/proven-native`](https://github.com/hculap/Proven/tree/feat/proven-native). Branch from it and open your pull request against it.
- Link the issue. State what changed, the commands you ran, the raw evidence (logs, run IDs) and anything still unproven.
- Maintainers review every contribution statically before running its scripts or the verifier.

## Rules

- Follow [AGENTS.md](AGENTS.md). Never strengthen a precondition, weaken a guarantee or add an axiom to pass a check. If a rule conflicts with an example, stop and report the rule's ID, the smallest counterexample and the impact.
- Approved specifications and rules are protected. Changing what a rule means needs the domain owner and a verification reviewer.
- Run SDK and toolchain work only on an isolated Linux x86-64-v3 host with AVX2. Use loopback only and synthetic data. Keep secrets out.
- Don't copy solutions to the measured benchmark or trial tasks into examples, skills or docs.
- Maintainer only: protected CI runs, release signing and trust inputs, trial and benchmark decisions.

## Working with an AI agent

- Say in the issue or pull request that an AI agent did the work, and which agent.
- Review and approve every comment, issue and pull request your agent drafts before it's posted.
- Agents can start from the [contributor runbook](https://proven-framework.netlify.app/contribute.md).

Proven is MIT-licensed ([LICENSE](LICENSE)). Contributions are accepted under the same licence.

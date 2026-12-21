# Contributing to Proven

Proven is built in the open by people and their coding agents. Agents are welcome. A person answers for every line and approves everything an agent posts.

## Find work

The [community board](https://github.com/users/hculap/projects/20) holds all open work.

| Column | Meaning |
| --- | --- |
| Triage | New issues and ideas waiting for a maintainer |
| Design | Accepted. The approach, the rules it touches and the done-check are being settled in the issue |
| Ready to take | Scoped, with a done-check. Unassigned ones are free |
| In progress | Claimed and assigned |
| Verification | A pull request is open. The maintainer reviews it and re-runs its evidence |
| Done | Merged or closed |

New here? Start with a [`good first issue`](https://github.com/hculap/Proven/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22). Issues labelled [`agent-ready`](https://github.com/hculap/Proven/issues?q=is%3Aissue+is%3Aopen+label%3Aagent-ready) are scoped tightly enough for a coding agent to finish without questions. Issues labelled `needs SDK host` need a Linux x86-64-v3 machine with AVX2 and the SDK ([setup runbook](https://proven-framework.netlify.app/start.md)). Everything else works on any machine.

## Take a task

1. Pick an unassigned issue in **Ready to take**.
2. Check that nobody is working on it already:

   ```sh
   gh issue view <number> --repo hculap/Proven --comments
   gh issue view <number> --repo hculap/Proven --json assignees,closedByPullRequestsReferences
   ```

3. Comment that you're taking it, with a plan of a few lines. Say whether an AI agent is doing the work.
4. A maintainer assigns you and moves the card to **In progress**. Hold one task at a time until your first pull request is merged.
5. A claim lapses after 14 days without an update, and the task goes back to **Ready to take**. If you need longer, post a short update.

## Pitch an idea

[Open an issue](https://github.com/hculap/Proven/issues/new/choose) and choose **Pitch an idea**. Describe the problem, the part of the [PRD](Proven-PRD.md), [user guide](docs/sdk/USER-GUIDE.md) or [skills](skills/) it touches, and the check that would show it works.

Ideas start in **Triage**. An accepted idea moves to **Design**, where the approach and its done-check are worked out in the issue. This is the most valuable place to help: turn a problem into a solution precise enough for an agent to implement. Build only once the issue reaches **Ready to take**.

## Report a bug or friction

Choose **Report a bug or friction**. Include the exact commands, the full output, your OS and CPU, and the SDK release.

## Make the change

- **Open a pull request only for an issue that reached Ready to take and was assigned to you.** Pull requests that don't implement one are closed. Work the maintainer asks for directly is exempt.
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

- Fully autonomous agents, running without a person who reviews their work, must not contribute. Their issues and pull requests are closed.
- Your agent asks you before every commit, push, issue, comment and pull request. Review what it drafts before it's posted.
- Say in the issue or pull request which agent did the work. Add an `Assisted-by: <agent name>` trailer to each commit the agent wrote, not `Co-authored-by`.
- Agents can start from the [contributor runbook](https://proven-framework.netlify.app/contribute.md).

Proven is MIT-licensed ([LICENSE](LICENSE)). Contributions are accepted under the same licence.

# Proven

**Let AI write your API. Require proof it follows your rules.**

Proven is an open-source API framework for coding agents, built on [Rattle](https://github.com/anthropics/rattle), a Rust-like language where code can carry a machine-checked proof. You declare the API, and your agent writes the handlers in Rattle and proves them. `proven dev` builds a preview after you save. `proven build` proves the whole program against approved business rules before it produces a binary.

It is experimental, runs on Linux x86-64-v3 with AVX2 (on Windows in WSL 2) and answers only on `127.0.0.1`. See [provenapi.org](https://provenapi.org) for a tour and [docs.provenapi.org](https://docs.provenapi.org) for the documentation.

It is also early, and there is room for you: [take a task, pitch an idea or tell us what broke](#build-proven-with-us).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/who-holds-what-dark.png">
  <img src="docs/assets/who-holds-what-light.png" width="800" alt="You approve the rules. Your agent writes the code and the proofs. Proven checks the program against the rules. If they are proved, proven build makes a binary. If not, the agent gets the rule, the line and a suggested action. For your own API, someone else reviews the rules and an operator proves each version on an offline Linux machine.">
</picture>

## Try it

Give this prompt to your coding agent on such a machine. On a Mac there is [no confirmed way yet](https://docs.provenapi.org/start/platforms), but many [tasks](#build-proven-with-us) need no SDK.

> Read https://provenapi.org/start.md. Check this machine against the documented prerequisites and ask me before downloading or installing anything. If I approve and the machine is supported, follow the setup guide, run the Hello example and show me its response. Then ask me what endpoint I want, add it and show me its answer. If the machine is unsupported, explain the Inventory example instead.

The same [runbook](https://provenapi.org/start.md) has every command if you prefer to do it yourself. With the SDK installed, start here.

```sh
proven new my-api
cd my-api
proven dev
```

```sh
curl --noproxy '*' http://127.0.0.1:8080/hello
```

Keep `proven dev` open and [add your own endpoint](docs/sdk/USER-GUIDE.md#add-your-own-endpoint). The example takes four files.

## What runs, and what is proved

| Command | What you get |
| --- | --- |
| `proven dev` | Any API you declare, compiled and served after every save. This is a preview that no proof covers. For the unchanged Hello starter, the full proof runs behind it and the proved program takes over. |
| `proven check` | The open proof goals of an approved project, each with its file and line. |
| `proven build` | A proof of the whole program, then the binary. It refuses a source that nobody approved. |

The installed SDK has approved rules only for the Hello starter and one fixed variant of it. Your own API runs as a preview right away. To prove it, someone other than you reviews its rules, and [an operator](docs/operator/README.md) approves and proves each version on an offline Linux machine. You can also prove it with [plain Bazel and your own build of Rattle](https://docs.provenapi.org/guides/own-compiler), where nobody but you checks the rules.

## Does the 100th vote count?

In the [voting example](examples/voting-r7) an option takes at most 100 votes. An agent can read that as "full at 99", write that handler, and write tests that never try the 100th vote. Everything is green.

The [contract](examples/voting-r7/specs/Contract.antt) says it in AnTT, the proof language of Rattle. Here `n` is the chosen option's vote count and `s` the current state:

```text
attempt s i k n updated = cond (leb 100 n)
    record { decision = Full; next = s }
    record { decision = Recorded record { id = i; option = k; count = n + 1 }; next = updated }
```

A [handler](examples/voting-r7/bodies/vote.rt) that stops at 99 has no proof. Tests check the cases that someone thought of. The proof covers every valid state and request.

| Votes for option 1 | `POST /polls/1/votes` with `{"option":1}` | Votes after the request |
| --- | --- | --- |
| 99 | `200` · recorded, `count` is 100 | 100 |
| 100 | `409` · `option_full` | 100 |
| poll 1 does not exist | `404` · `unknown_poll` | nothing changes |

An agent wrote this contract, the handlers and the proofs in a [recorded run](docs/evidence/voting-r7/README.md).

## What does a proof cover?

In the voting example: which answer a request gets, which counter changes, and that no counter goes above 100. The [inventory example](docs/INVENTORY.md) has its own [list of obligations](./Proven-PRD.md#091-required-antt-claims).

Separate tests on the verified executable check HTTP parsing, routing, JSON, and actual changes to process state. The proof does not guarantee response delivery, availability, or durability after a crash. See [PRD §09.2](./Proven-PRD.md#092-binding-a-route-to-a-proof) and [§10](./Proven-PRD.md#10-trusted-computing-base-and-limits) for the assumptions.

## Find your way

| You want to | Read |
| --- | --- |
| Build an API | [Documentation](https://docs.provenapi.org), [user guide](docs/sdk/USER-GUIDE.md) and [daily development](docs/sdk/DEVELOPMENT.md) |
| See complete projects | [Hello](examples/hello), [Echo](examples/echo), [Voting](examples/voting-r7) and [Inventory](docs/INVENTORY.md) |
| Connect an agent | [Agent skills](APPLICATION.md) and [MCP tools](docs/mcp/README.md) |
| Prove your own rules | [Operator's guide](docs/operator/README.md) |
| Use a compiler you built yourself | [Your own compiler](https://docs.provenapi.org/guides/own-compiler), to compare with the SDK's or to prove with plain Bazel |
| Follow the project | [Requirements](Proven-PRD.md), [the status of each](docs/REQUIREMENTS-MATRIX.md) and [current work](docs/IMPLEMENTATION-STATUS.md) |

## Build Proven with us

Proven is built in the open by people and their coding agents. Many tasks run on any machine, a Mac included, and need no SDK.

- **Take a task.** Pick a [`good first issue`](https://github.com/proven-api/Proven/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) or anything in *Ready to take* on the [community board](https://github.com/orgs/proven-api/projects/1). Comment with a short plan to claim it.
- **Pitch an idea.** [Open an issue](https://github.com/proven-api/Proven/issues/new/choose). The design is settled there before anyone builds.
- **Try it and tell us.** [Report](https://github.com/proven-api/Proven/issues/new/choose) what failed or got in your way, with the full output.

[CONTRIBUTING.md](CONTRIBUTING.md) covers the flow and the rules. To let your agent find something that fits you, give it this prompt.

> Read https://provenapi.org/contribute.md, then the repo at https://github.com/proven-api/Proven/tree/main. Show me up to three ways you could help build Proven, with a plan for each, or pitch one new idea. Don't post anything on GitHub until I approve.

Proven is MIT-licensed ([LICENSE](LICENSE)). It is an independent project. Anthropic, which published Rattle, does not make, sponsor or endorse it. Rattle is a research preview that its authors do not maintain, so Proven pins one exact revision, [`3237c14`](https://github.com/anthropics/rattle/commit/3237c1496bb7566637d2bacf51c67d8c984d4e56).

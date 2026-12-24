# Proven

**Let AI write your API. Require proof it follows your rules.**

Proven is an open-source API framework for coding agents, built on [Rattle](https://github.com/anthropics/rattle), a Rust-like language where code can carry a machine-checked proof. You declare the API, and your agent writes the handlers in Rattle and proves them. `proven dev` serves every save. `proven build` proves the whole program against approved business rules before it produces a binary.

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

The installed SDK has approved rules only for the Hello starter and one fixed variant of it. Your own API runs as a preview right away. To prove it, someone other than you reviews its rules, and [an operator](docs/operator/README.md) approves and proves each version on an offline Linux machine.

## Can a customer reserve the entire stock?

Yes. For a valid request and a known product, the reservation must succeed exactly when `quantity <= available`. Using `<` would turn away a customer who ordered exactly what was left. Tests check the cases that someone thought of. The proof covers every valid quantity.

The [inventory example](docs/INVENTORY.md) starts with stock `(10, 4)` for products `1` and `2` ([PRD §05.2](./Proven-PRD.md#052-http-profile-and-demonstrator-state)).

| Body of `POST /reservations` | Expected result | Stock after the request | Source |
| --- | --- | --- | --- |
| `{"id":1,"quantity":10}` | `200` · All requested units reserved | `(0, 4)` | [PRD §02](./Proven-PRD.md#02-problem), [§A.1](./Proven-PRD.md#a1-boundary-corpus-and-operation-history) |
| `{"id":1,"quantity":11}` | `409` · `insufficient_stock` | `(10, 4)` | [PRD §05.3](./Proven-PRD.md#053-data-grammar-and-error-behavior), [§09](./Proven-PRD.md#09-formal-inventory-specification), [§A.1](./Proven-PRD.md#a1-boundary-corpus-and-operation-history) |

## What does a proof cover?

The [proof obligations in PRD §09.1](./Proven-PRD.md#091-required-antt-claims) cover validation of decoded numeric fields, typed dispatch, reservation decisions, stock balances and reads. Stock must stay within bounds across any finite sequence of model steps.

Separate tests on the verified executable check HTTP parsing, routing, JSON, and actual changes to process state. The proof does not guarantee response delivery, availability, or durability after a crash. See [PRD §09.2](./Proven-PRD.md#092-binding-a-route-to-a-proof) and [§10](./Proven-PRD.md#10-trusted-computing-base-and-limits) for the assumptions.

## Find your way

| You want to | Read |
| --- | --- |
| Build an API | [Documentation](https://docs.provenapi.org), [user guide](docs/sdk/USER-GUIDE.md) and [daily development](docs/sdk/DEVELOPMENT.md) |
| See complete projects | [Hello](examples/hello), [Echo](examples/echo) and [Inventory](docs/INVENTORY.md) |
| Connect an agent | [Agent skills](APPLICATION.md) and [MCP tools](docs/mcp/README.md) |
| Prove your own rules | [Operator's guide](docs/operator/README.md) |
| Follow the project | [Requirements](Proven-PRD.md), [the status of each](docs/REQUIREMENTS-MATRIX.md) and [current work](docs/IMPLEMENTATION-STATUS.md) |

## Build Proven with us

Proven is built in the open by people and their coding agents. Many tasks run on any machine, a Mac included, and need no SDK.

- **Take a task.** Pick a [`good first issue`](https://github.com/proven-api/Proven/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) or anything in *Ready to take* on the [community board](https://github.com/orgs/proven-api/projects/1). Comment with a short plan to claim it.
- **Pitch an idea.** [Open an issue](https://github.com/proven-api/Proven/issues/new/choose). The design is settled there before anyone builds.
- **Try it and tell us.** [Report](https://github.com/proven-api/Proven/issues/new/choose) what failed or got in your way, with the full output.

[CONTRIBUTING.md](CONTRIBUTING.md) covers the flow and the rules. To let your agent find something that fits you, give it this prompt.

> Read https://provenapi.org/contribute.md, then the repo at https://github.com/proven-api/Proven/tree/main. Show me up to three ways you could help build Proven, with a plan for each, or pitch one new idea. Don't post anything on GitHub until I approve.

Proven is MIT-licensed ([LICENSE](LICENSE)). It is an independent project. Anthropic, which published Rattle, does not make, sponsor or endorse it. Rattle is a research preview that its authors do not maintain, so Proven pins one exact revision, [`3237c14`](https://github.com/anthropics/rattle/commit/3237c1496bb7566637d2bacf51c67d8c984d4e56).

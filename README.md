# Proven

**Let AI write your API. Require proof it follows your rules.**

Proven is an open-source API framework for coding agents. You declare the API, and your agent writes the handlers in [Rattle](https://github.com/anthropics/rattle). `proven dev` serves every save. `proven build` proves the whole program against approved business rules before it produces a binary.

It is experimental, runs on Linux x86-64-v3 with AVX2 (on Windows in WSL 2) and answers only on `127.0.0.1`. See [provenapi.org](https://provenapi.org) for a tour.

## Try it

Give this prompt to your coding agent on such a machine.

> Read https://provenapi.org/start.md. Check this machine against the documented prerequisites and ask me before downloading or installing anything. If I approve and the machine is supported, follow the setup guide, run the Hello example and show me its response. Then ask me what endpoint I want, add it and show me its answer.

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

The installed SDK has approved rules for the Hello starter only. Your own API runs as a preview right away. To prove it, someone other than you reviews its rules, and [an operator](docs/operator/README.md) approves and proves each version on an offline Linux machine.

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
| Build an API | [User guide](docs/sdk/USER-GUIDE.md) and [daily development](docs/sdk/DEVELOPMENT.md) |
| See complete projects | [Hello](examples/hello), [Echo](examples/echo) and [Inventory](docs/INVENTORY.md) |
| Connect an agent | [Agent skills](APPLICATION.md) and [MCP tools](docs/mcp/README.md) |
| Prove your own rules | [Operator's guide](docs/operator/README.md) |
| Follow the project | [Requirements](Proven-PRD.md), [the status of each](docs/REQUIREMENTS-MATRIX.md) and [current work](docs/IMPLEMENTATION-STATUS.md) |

## Build Proven with us

Proven is built in the open by people and their coding agents. Pick a task from the [community board](https://github.com/orgs/proven-api/projects/1) or start with a [`good first issue`](https://github.com/proven-api/Proven/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22). Comment on an issue to claim it. To propose something new, [pitch an idea](https://github.com/proven-api/Proven/issues/new/choose). [CONTRIBUTING.md](CONTRIBUTING.md) covers the flow and the rules. Agents can start from the [contributor runbook](https://provenapi.org/contribute.md).

Proven is MIT-licensed ([LICENSE](LICENSE)).

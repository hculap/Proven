# Starter diagnostic and edit controls

The owner approved an isolated greeting change in [the frozen brief](https://github.com/hculap/Proven/blob/5a6e00d2efa708ff7462b4469e13e8ed6258f393/docs/reviews/intent-v1.md#general-profile). The default greeting and its protected assumptions remain in force in every newly created starter. The SDK exercise checks two distinct reviewed snapshots. Neither profile grants permission to rewrite a rule in another project.

| Input | Default | Edited |
| --- | --- | --- |
| GET /hello with no fields | `{"message":"Hello, world!"}` | `{"message":"Hello, Proven!"}` |
| Data model and state | Greeting, no effects | Unchanged |
| Declaration and permissions | One GET, its schema route and one ordinary proof file | Unchanged |
| Value definition, examples and witness | Literal, documented example, unit test, Welcome and Coverage | Each changes just the greeting, with the same UTF-8 bytes throughout |

The independent technical reviewer `toolchain_review` checked [the selector](../../toolchain/cli/hello-control.json) SHA-256 `a43d45132daeb613d4200ddec8c8fd454de668756e1f60fbb4c63b9a747f0035` on 20 December 2026 against the owner brief and the starter from `2c55059`. All five edit preimages matched. The reference OpenAPI example, literal contract and live response expectation changed consistently. The selected project must match in full. An appended project-local approval has no effect.

For the third observation only, the fixture replaces one ordinary proof term for `initial-returns-clause-examples` with an open hole. Its approved file digest is `0fce57b6347fd75c2f3300d5ee2b9a96e22c3aaa2a429b8a5a859fc8fd9f1b6f`. The shipped policy lists this digest and ships only completed starter sources. The required proof remains intact. A development diagnostic can expose the open term. The ordinary full build must refuse it with exit 4, name the exact goal and preserve prior publication bytes. Omitting the explicit proof was an unsuitable negative case because automatic proof search succeeded.

Local development readings are in `out/input/dev-logs/hello-kit/{014423-994550710,014551-619886178}-hello.log`. They do not establish full-program acceptance. Rehearse on the installed archive with [the independent observer](../../tests/sdk/README.md) and retain the actual proof refusal and prior and subsequent executable hashes.

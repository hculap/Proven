# Inventory qualification and policy preflight

The [authenticated prerequisite](../../evidence/qualification-r6b/README.md) at [33b8dca](https://github.com/hculap/Proven/tree/33b8dca9e389ad17a91be17f26c852e53cca5742) has a separate [independent review](../../evidence/qualification-r6b/REVIEW.md). The five files here are an exact copy of the qualification output for `independent.py freeze`. SHA-256 of `prerequisites/subject.json` is `b3f0587c5461445e05e9f99e74bd7ca75d0cc6402dc84bc4d706d1a0876352ab`.

The operator-only `t13-freeze` job produces a policy proposal. It receives no client, model credentials, implementation, agent submission or review grant. This directory has no trial approval. A measured session requires three prior decisions tied to the exact selected proposal and a separate single-use issuance. Keep all earlier attempts at qualification and controller preflight in the history.

## Superseded, unissued proposal

The [model-free freeze](https://github.com/hculap/Proven/actions/runs/50634772327) used source `989057701e3010b6f4e52f4d17759c9da0c68eb4`. Its [independent static review](REVIEW.md) and [pins](pins.json) cover 88 members. Policy `e7ee148c5df17b76b689e57bc9072f277f02ce6275e31ff57005b59ea421eb25` has no grant. No attempt began.

Before a new proposal, the operator clarified how the Inventory task takes precedence over generic SDK examples. Preserve the supplied manifest format, pass the run identifier in two command arguments and keep local shell variables distinct from arguments sent to the worker. The [updated assignment](../t13-assignment.md) requires its own freeze, reviews and registration. It does not change the required decisions, obligations, writable regions, tests or budgets.

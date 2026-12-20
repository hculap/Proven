# R6 acceptance controls

The [independent review](formal.md) distinguishes AnTT implications and the tests of their concrete bindings. The [prepared selection](prepared.json) fixes the grouped program runs, reader inputs and comparison digests. The [external snapshot](external.json) records the active GitHub controls queried on 20 December 2026.

## CLI and MCP

An independent reader matched the twelve groups in [early controls](https://github.com/hculap/Proven/actions/runs/50614691905) and [late controls](https://github.com/hculap/Proven/actions/runs/50613417610) against the 261 product entries at `e622f4cd2a2f13959a33a4510a006a1796a455c6`. Summing `groups[*].calls` gives 368 calls. The sum of `groups[*].counts.consumed` is 891 checked consumptions, including authorization checks within a single call. The calls use the source-built development host `68fdf9b6d92efe191a8a0463a425ca84c4e2683b6130e4c274f0e580fedd45c7`. The [signed SDK controls](https://github.com/hculap/Proven/actions/runs/50619066562) exercise the release host separately.

Execute from a full checkout containing both worker source commits and the selected readers. The first command requires read access to GitHub Actions and enough scratch space for the compressed archives. The second runs offline. The files inside the archives are never executed by either reader.

```sh
set -eu
scratch=$(mktemp -d)
python3 -IBS tests/decision/reacquire.py fetch "$scratch/selection"
python3 -IBS tests/decision/reacquire.py verify "$scratch/selection" >"$scratch/replay.json"
python3 -IBSO tests/decision/reacquire_checks.py "$scratch/selection" "$scratch/replay.json" -v
```

The first reread encountered an incorrect type check on the empty conflict map. The corrected reader requires an empty object, as emitted by `audit.py`. On the same fresh captures the verification succeeded and both tests passed with 308 single-field or membership changes rejected. The index hash was `1a60f38fd2846785aef6a89b145bf09285d7e42f55b1c8be122edc6c7b1dbee1` and the reply hash was `d4ea3fa2a41f1f961c1f0514f994393d0f0339a91d9eb392eee585e7a18c7128`. A later acquisition may change the observation metadata. Every new acquisition must authenticate that metadata and its enclosing capture, and reproduce the pinned archive, job and decision content.

## Required check and queue history

GitHub ruleset 30019232 on `main` requires `Proven / reviewed-acceptance` from the GitHub Actions app with ID 15368. It has strict checking and no bypass actors. The live rule digest in [external.json](external.json) was unchanged after activating ruleset 30047488 for the seven additional controller queues at 13:30 UTC. The latter blocks force updates and deletion. It cannot retroactively attest earlier history, prevent a trusted maintainer from appending a commit, or establish that a workflow's own contents are honest. Authenticate the controller commit, its complete history and the effective rules independently. The [observer](../../../toolchain/decision_ci/README.md) records real hosted outcomes and exercises the CI consumers offline.

```sh
gh api repos/hculap/Proven/rules/branches/main
for n in 30019232 30047488; do
  gh api "repos/hculap/Proven/rulesets/$n"
done
```

These records cover the stated consumers. The release adjudicator, measured trials and clean replays each need their own evidence.

## CI outcomes on the 33b8dca baseline

[The authenticated observer](https://github.com/hculap/Proven/actions/runs/50632959572) used 3c98befcfbeba368eedb02d22de55e70029fff91. [Its acquisition](controller-b.json) and [review summary](controller-b-review.json) bind 61 controls, nine publisher refusals and three digest exchanges. The [accepted controller](../qualification-r6b/README.md) and [wrong checker](https://github.com/hculap/Proven/actions/runs/50618063045) were both observed on GitHub. The latter was refused at verdict import and had a secondary cleanup failure. The offline replay reads recorded bytes and restores the original inputs. It does not re-execute the checker or grant authority to these records.

The first [observer job](https://github.com/hculap/Proven/actions/runs/50632280595) stopped on the GitHub client's escape-sequence refusal. [Probing help](https://github.com/hculap/Proven/actions/runs/50632796567) still omitted the flag from the raw log request. The successful revision consumes raw log bytes only in a private pipe, requesting [unmodified data](https://cli.github.com/manual/gh_api) only when that exact refusal is received. Every run used the same original jobs. All 16 offline tests passed. The acquisition below requires live checks with the original identity.

```sh
set -eu
d=$(mktemp -d)
expected=$PWD/docs/evidence/controls-r6/controller-b.json
git clone --local --no-hardlinks . "$d/source"
cd "$d/source"
git switch --detach 3c98befcfbeba368eedb02d22de55e70029fff91
git fetch https://github.com/hculap/Proven.git refs/heads/ci/proven-acceptance
python3 -IBS toolchain/decision_ci/test_offline.py -v
python3 -IBS toolchain/decision_ci/collect.py --control 3c98befcfbeba368eedb02d22de55e70029fff91 \
  --run 50632959572 --out "$d/protected"
cmp "$d/protected/authenticated.json" "$expected"
```

Run it from the named observer revision. The selector on the development branch advances for each separately reviewed pair. Keep the saved digests and compare copies across checkouts.

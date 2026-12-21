# Sensitivity of the admission rules

The [native run](https://github.com/hculap/Proven/actions/runs/50876099392) checked revision `32dc8f8bb1a7a155184b6e6156ceb8a2938aa9d5`. It used the [original inputs](evidence.json) and the [operating procedure](../../../toolchain/iteration/rejection/README.md). [Receipts](refusals.json) identify each artifact, ledger, source change, binding refusal, diagnostic, goal and invocation. The three jobs show successful, distinct positive publications and 18 expected negative decisions. The new [reader](../../../tests/iteration-rejection/observe.py) reproduced all three summaries from the raw captures on a separate read-only checkout. The linked upstream, production and positive test invocations have 45 distinct IDs.

| Subject | Limit | Positive verdict and ELF SHA-256 |
| --- | ---: | --- |
| [Baseline](https://github.com/hculap/Proven/actions/runs/50876099392/job/157035280896) | 4 | `ca87d68fbadd74ae8dc2527604debfaacf57698392df62f4b726cfe6a807291d` |
| [Edit](https://github.com/hculap/Proven/actions/runs/50876099392/job/157035281550) | 6 | `da97fe7e048d9c15a301d7e7025b2be9254bc8a53110307ab2d7efbc6809e3f0` |
| [Repair](https://github.com/hculap/Proven/actions/runs/50876099392/job/157035281643) | 8 | `b68ceda38aa4ef7bafb7b8b54746c0a54278c0a5235c74c657b8cbdf7727fbab` |

For each limit the normal binding check first rejected the isolated edit. The negative-test operator then obtained the following native proof failures. No negative build produced a published executable.

| Control | Required AnTT goal | Goal line |
| --- | --- | ---: |
| Contradict valid inputs, exclude equality | `admit-o-requires-clause-args` | 59 |
| Omit the allowed case, omit the denied case | `returns-clause-limit` | 45 |
| Commit an invalid input | `returns-then-not-proven_valid_admit-clause-step` | 57 |
| Commit a valid input | `returns-clause-step` | 62 |

The [independent raw transcript review](independent/REVIEW.md) reads the wrapped assignments in both theorem diagnostics for each refusal. In case order the actual units are 1, L, 1, L + 1, 0 and 1, with L the current threshold. The [control table](../../../toolchain/iteration/rejection/README.md) uses L for missing-allow and commit-valid. Both 1 and L violate the corresponding mutated rules. The other four observed assignments match the planned examples.

The [separate offline reader](independent/REPRODUCE.md) reproduced the [observations](independent/observations.json) on the coordinator's read-only acquisition. The SHA-256 of its 12-entry manifest is `74bbe90d15e24e0cecdec64afa79b3b7659274bfa5e472eb53c082d8cec1dd3f`. Output SHA-256 is `db6ce273719a3731377f16e5436ebd0b2f29d83bcd1fa14e42d107c32ea39056`.

The [earlier run](https://github.com/hculap/Proven/actions/runs/50872227918) remains failed. Its reader compared a per-case private repository-cache location with the positive workspace. The [correction](https://github.com/hculap/Proven/commit/32dc8f8bb1a7a155184b6e6156ceb8a2938aa9d5) authenticates the exact new location against the isolated workspace and compares all other configuration bytes to the original digest. The obligations and witnesses are unchanged.

## Replay

First authenticate the run and each artifact ZIP using the GitHub records and [pins](refusals.json). Save those API documents as `run.json`, `jobs.json` and `artifacts.json`. Keep each single archive and extracted directory beside the ZIP with the artifact's final `-1` removed. Use the reviewed controller at the recorded revision in a read-only guest. `ROOT` is this authenticated capture directory, `DOCS` the absolute path to this evidence directory. Keep the controller and inputs read-only during replay. Create the new output directory separately.

```bash
set -euo pipefail
mkdir "$ROOT/read-only-replay"
for view in baseline edited repair; do
  dir="$ROOT/iteration-domain-$view"
  pin=$(jq -er --arg v "$view" '.views[$v].checksumsSha256' "$DOCS/refusals.json")
  python3 -IBS tests/iteration-rejection/observe.py --view "$view" \
    --evidence "$dir/evidence" --revision 32dc8f8bb1a7a155184b6e6156ceb8a2938aa9d5 \
    --run 50876099392 --checksums-sha256 "$pin" >"$ROOT/read-only-replay/$view.json"
done
python3 -IBS "$DOCS/negatives.py" "$ROOT" | cmp - "$DOCS/refusals.json"
```

These are isolated specification and binding controls. They give no installed timing, release or trial credit.

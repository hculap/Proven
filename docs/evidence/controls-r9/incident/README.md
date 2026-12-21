# Incomplete result-loss exercise on R9

The [first modern late worker](https://github.com/hculap/Proven/actions/runs/50800249825/job/156772335268) failed. [The original offline auditor](first-result.json) also rejected it with exit 1. Its receipt pins the ZIP, capture and original observation. The [independent diagnosis](REVIEW.md) and [call reconstruction](result.json) confirm that the observer never removed the required second proof reply. A successful response under those conditions tests no refusal. The precise cause of the missed intervention was not recorded.

[The new complete group](https://github.com/hculap/Proven/actions/runs/50815967676) runs at `23b8982c5bd066aec6ce44019e2a988bd6d8b13e`. Relative to `eb28db19e760a4a5729c2cd87b154959b521aa1c` the scheduler selects only `modern-late`. All 274 covered file contents and modes match under `b90cc52c046c3e66b072a05872a74b13501cac3f2595f541b7ad245d36fe543a`. The observer, application, checker, expectations and workflow are unchanged. The original job contributes zero cases to the acceptance selection. These are engineering controls, with no measured participant.

## Reconstruct the original failure

Run from a trusted checkout while the original assets are available. The [reader](check.py) verifies the archive, authenticated input digests, local extracts, observation, original log and cross-links. It never executes a file from the archive.

~~~bash
set -euo pipefail
umask 077
D=$(mktemp -d)
P=docs/evidence/controls-r9/incident
mkdir -p "$D/fault/review" "$D/runs"
cp "$P"/{check.py,REVIEW.md,result.json,pins.sha256} "$D/fault/review/"
(cd "$D/fault/review"; sha256sum --strict -c pins.sha256)
gh api repos/hculap/Proven/actions/jobs/156772335268/logs >"$D/runs/job-156772335268.log"
gh api repos/hculap/Proven/actions/artifacts/17442980010/zip >"$D/fault/faults.zip"
echo "d425c87b63fb2a34ee6f48d466c2d82dc1b813b8d468bae1657777ad6b4b8b73  $D/fault/faults.zip" | sha256sum --strict -c -
(
  cd "$D/fault"
  unzip -p faults.zip decision.tar.zst >decision.tar.zst
  echo "844730a141ffa82faf618906a83d5de78625feeaad57342bb9d1e557739c2854  decision.tar.zst" | sha256sum --strict -c -
  tar --zstd -tf decision.tar.zst >filelist
  mkdir call6
  client=evidence/decision/test/006-modern-test-prove-2/client
  tar --zstd -xf decision.tar.zst --no-same-owner --no-same-permissions \
    -C call6 "$client"/{command.json,stdout,stderr,observer.json}
)
python3 -IBS "$D/fault/review/check.py" | cmp - "$P/result.json"
sha256sum "$P/first-result.json" "$P/result.json"
~~~

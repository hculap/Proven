# R8 installed checker controls

[Worker 156669658022](https://github.com/hculap/Proven/actions/runs/50769878315/job/156669658022) used the [signed R8 SDK](../sdk-r8/descriptor.json) and the [pinned request](installed-ticket.json). The [independent review](installed-review.json) checked the original ZIP and all 2,039 members listed in its manifest. The Rust executable was `3f72319f8dd39ee7bcb71dc4efe91752d86a154e8dc77cba7e786d0f488c4d9a`.

| Result in the installed starter and default read-only MCP session | Observations |
| --- | ---: |
| Positive | 16 |
| Missing or substituted checker refused with `SDK_PIN` | 12 |
| Withheld checker result refused with `CHECKER_REJECTED` | 4 |

The same review tracks 50 requests. The client consumed 46 replies. Four deliberately withheld results cover authorization, proof, strict acceptance and display. Four additional parser checks ran separately. The successful report and the recovery refusal retained the same proved Hello ELF `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc`. Withholding the required result left the recovery report `REJECTED`. Neither this test nor the [AIV review](formal.md) confers release approval.

## Repeat from a trusted checkout

Use a machine with read access to GitHub Actions, Git, the GitHub CLI, jq, zstd and Python. The collector reads the exact controller and artifact. The offline replay takes separate metadata and ZIP pins from that acquisition. Run the following in Bash from the checkout containing this note.

```bash
set -euo pipefail
umask 077
STAGE=$(mktemp -d)
cp docs/evidence/controls-r8/installed-ticket.json "$STAGE/ticket.json"
TICKET_RECORD_SHA256=e39d23ab4a25d6bfc9096ae051250a4b7b677a132fbf45c2112fbc83a9f60094
echo "$TICKET_RECORD_SHA256  $STAGE/ticket.json" | sha256sum --strict -c -
git init -q "$STAGE/source"
cd "$STAGE/source"
git remote add origin https://github.com/hculap/Proven.git
git fetch --no-tags origin refs/heads/ci/proven-installed-controls
git merge-base --is-ancestor 6f1fba0753a5eb6e79572617ba81d87caaff6771 FETCH_HEAD
git checkout --detach 7dde37421827058d57ae24aa291c838d573a4dab
D=toolchain/install-checks/decision
args=(--ticket "$STAGE/ticket.json" --ticket-sha256 "$TICKET_RECORD_SHA256"
      --run 50769878315 --job 156669658022)
python3 -IBS "$D/installed.py" collect "${args[@]}" --out "$STAGE/results" >"$STAGE/capture.json"
(cd "$STAGE/results" && sha256sum --strict --quiet -c pins.sha256)
meta=$(jq -er .metadataSha256 "$STAGE/capture.json")
zip=$(jq -er .zipSha256 "$STAGE/capture.json")
test "$zip" = 5517331eff843675f8e65e7e0a9061aff1d128b8f8345c07d7202d3b829fbf84
python3 -IBS "$D/installed.py" replay "${args[@]}" --capture "$STAGE/results" \
  --metadata-sha256 "$meta" --zip-sha256 "$zip" --out "$STAGE/replay"
(cd "$STAGE/replay" && sha256sum --strict --quiet -c pins.sha256)
for file in custody.json inventory.json raw/checksums.txt replay.json
do
  cmp "$STAGE/results/$file" "$STAGE/replay/$file"
done
echo "3b47d3affe7b48a70e3c29cbed19b8efac6d85aeff84f3a169219f1cd738f59f  $STAGE/replay/replay.json" | sha256sum --strict -c -
```

The [independent reader](installed-review.json) and a second clean checkout matched the first projection. The original acquisition list has digest `744befd2223400dc5f9b73281e8a11ba6276ebf3a9ad7b3e292f021b0188e8bb`. The offline replay list has digest `9c466628cd8a0be624ef4456d1ceb1c35f9714f5efc026d98d9fa4fbdf946387`. The latter references its verified inputs and omits the original ZIP and API capture. The two manifests differ by design. Only use fresh pins for a new acquisition.

[External policy capture](external.json) records the check required on `main` and the effective rules on eight named branches. No protection claim is made for the separate installed-control queue. Recheck the live settings at acceptance.

# R9 installed checker controls

The [independent review](installed-review.md) and its [measurements](installed-review.json) cover [the original job](https://github.com/hculap/Proven/actions/runs/50807461579/job/156796749830). The [ticket](installed-ticket.json) binds the separate [signed SDK](../sdk-r9/descriptor.json), Hello starter, checker and controller. Replaying all 32 calls recovered 16 positives, 12 refusals for a missing or substituted checker, and four refusals after loss of a required result. Of the 50 requests, 46 had a consumed response. The remaining four cover authorization, proof, strict acceptance and display.

A successful proof in the recovery report refers to the **proof** response. The separate strict response was withheld. The report remained `REJECTED`. A build-side ELF from the earlier refused proof did not activate an application run or become a published client binary. MCP transports returned normal process exit while the respective tools reported their refusals.

## Independent acquisition

Run from the root of a trusted checkout. Use a private temporary directory with space to expand the original archive. Compare the raw custody files and replay inside this acquisition. The GitHub API observation time can change between downloads.

~~~bash
set -euo pipefail
umask 077
STAGE=$(mktemp -d)
cp docs/evidence/controls-r9/installed-ticket.json "$STAGE/ticket.json"
TICKET_RECORD_SHA256=85d88d2a718b399a2c838d7cc47f2c7421c9e7fff9847c3ac08f8cbc2aefff05
echo "$TICKET_RECORD_SHA256  $STAGE/ticket.json" | sha256sum --strict -c -
git init -q "$STAGE/source"
cd "$STAGE/source"
git remote add origin https://github.com/hculap/Proven.git
git fetch --no-tags origin refs/heads/ci/proven-installed-controls
git merge-base --is-ancestor cc59191a8c54b886d42a7e4cac1c47283d1dc519 FETCH_HEAD
git checkout --detach eb28db19e760a4a5729c2cd87b154959b521aa1c
D=toolchain/install-checks/decision
args=(--ticket "$STAGE/ticket.json" --ticket-sha256 "$TICKET_RECORD_SHA256"
      --run 50807461579 --job 156796749830)
python3 -IBS "$D/installed.py" collect "${args[@]}" --out "$STAGE/results" >"$STAGE/capture.json"
(cd "$STAGE/results" && sha256sum --strict --quiet -c pins.sha256)
meta=$(jq -er .metadataSha256 "$STAGE/capture.json")
zip=$(jq -er .zipSha256 "$STAGE/capture.json")
test "$zip" = aafeb55b39dd662183b994a55c90a86246f6b69dd99e608911fdfb1a64ca094c
python3 -IBS "$D/installed.py" replay "${args[@]}" --capture "$STAGE/results" \
  --metadata-sha256 "$meta" --zip-sha256 "$zip" --out "$STAGE/replay"
(cd "$STAGE/replay" && sha256sum --strict --quiet -c pins.sha256)
for file in custody.json inventory.json raw/checksums.txt replay.json
do
  cmp "$STAGE/results/$file" "$STAGE/replay/$file"
done
echo "66b67b2ab5784d91ccdc7256b372e4612d6a61d21211199950f6bc562835a5c9  $STAGE/replay/replay.json" | sha256sum --strict -c -
~~~

The original [prepared MCP loss observation](incident/README.md) is tracked separately.

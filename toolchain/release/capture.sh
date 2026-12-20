#!/bin/bash -p
# Preserve the original status, operator inputs, all reports and every refusal.
set -euo pipefail
[[ -n ${GITHUB_JOB-} && $GITHUB_WORKSPACE == "$PWD" ]]
mkdir -p out/rehearsal/evidence
cd out/rehearsal
for file in download* previous* lane.json host.json; do
    if [[ -f $file && ! -L $file ]]; then cp -- "$file" evidence/; fi
done
if [[ -d purpose ]]; then cp -a -- purpose evidence/; fi
if [[ -e evidence/failure.log ]]; then tail -20 evidence/failure.log; fi
if [[ -e evidence/exercise/result/capture/session.json ]]; then
    jq -c '[.exit,.error,[.steps[]|[.name,.status]]]' evidence/exercise/result/capture/session.json |cut -c1-1500
fi
if [[ -e evidence/samples/session.json ]]; then
    jq -c '[.exit,.error,[.steps[]|[.name,.exit]]]' evidence/samples/session.json |cut -c1-1500
fi
df -B1 .
find evidence -type f \
    -not -path 'evidence/exercise-state/guest/cache/*' -not -path 'evidence/exercise-state/guest/tmp/*' \
    -not -path 'evidence/exercise-state/tmp/*' \
    -not -path 'evidence/measurement-state/guest/cache/*' -not -path 'evidence/measurement-state/guest/tmp/*' \
    -not -path 'evidence/measurement-state/tmp/*' -print0 |sort -z > files
xargs -0r sha256sum <files >checksums.txt
if [[ -d evidence/exercise/result/capture/starter ]]; then
    find evidence/exercise/result/capture/starter -type d -print0 |sort -z >>files
fi
tar --zstd --no-recursion -cf "$GITHUB_JOB.tar.zst" checksums.txt --null --files-from files
sha256sum "$GITHUB_JOB.tar.zst"

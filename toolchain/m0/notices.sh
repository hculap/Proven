#!/bin/bash
# Keep the locked versions for the notice collector's temporary Cargo projects.
# The pinned serde_core 1.0.229 is yanked, so fresh resolution would reject it.
set -euo pipefail
script=upstream/rattle/bootstrap/notices.sh
echo "e5152dd0aaac0d65e322dd33a5fc1a8f2aded0e6ad21985e0d5b6cff804b9e15  $script" | sha256sum -c
# Only change the in-memory invocation. The script runs from the pinned tree
# with the original $0, and continues to copy each upstream notice verbatim.
collector=$(sed '/^copy_crate() {/,/^}/ { /| depend_on$/a\  install -m 644 Cargo.lock "$work/fetch"
}' "$script")
[[ $(grep -c 'install -m 644 Cargo.lock' <<< "$collector") == 2 ]]
bash -c "$collector" "$script"
git -C upstream diff --exit-code HEAD
test -s upstream/rattle/build/notices/README.md
grep -F '| serde_core | 1.0.229 |' upstream/rattle/build/notices/README.md
# Add the project-wide terms and the mathlib credit from upstream NOTICE.
for file in LICENSE NOTICE antt/mathlib/LICENSE antt/mathlib/NOTICE.md; do
  install -Dm644 "upstream/$file" "upstream/rattle/build/notices/$file"
done
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
    -C upstream/rattle/build -czf evidence/notices.tar.gz notices
sha256sum evidence/notices.tar.gz | tee evidence/notices.sha256

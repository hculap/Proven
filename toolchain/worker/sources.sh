#!/bin/bash
# Called in the offline-build preparation phase of a fresh hosted machine.
set -euo pipefail
here=$(realpath "$(dirname "$0")/..")
source "$here/pins.env"
[[ -d evidence && ! -e home && ! -e upstream ]]
mkdir home
export HOME=$PWD/home
"$here/host.sh" >evidence/machine.txt
git init -q upstream
git -C upstream remote add origin "$RATTLE_REPOSITORY"
git -C upstream fetch --no-tags --depth=1 origin "$RATTLE_REV"
git -C upstream checkout --detach "$RATTLE_REV"
[[ $(git -C upstream rev-parse HEAD) == "$RATTLE_REV" ]]
[[ $(git -C upstream rev-parse HEAD^{tree}) == "$RATTLE_TREE" ]]
test -z "$(git -C upstream status --porcelain --untracked-files=all)"
git -C upstream ls-files -s > evidence/upstream.txt
(cd upstream && sha256sum --strict -c "$here/upstream.sha256")

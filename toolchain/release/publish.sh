#!/bin/bash -p
# This is the only contents-write step. Never execute an SDK or a test here.
set -euo pipefail
umask 077
export PATH=/usr/local/bin:/usr/bin:/bin LC_ALL=C.UTF-8
repo=hculap/Proven
[[ $GITHUB_REPOSITORY == "$repo" && $GITHUB_JOB == publish && $GITHUB_ACTOR == hculap &&
   $GITHUB_TRIGGERING_ACTOR == hculap && $GITHUB_EVENT_NAME == push && $GITHUB_REF_TYPE == tag &&
   $GITHUB_WORKFLOW_SHA == "$GITHUB_SHA" && $(git rev-parse HEAD) == "$GITHUB_SHA" &&
   -z ${ACTIONS_ID_TOKEN_REQUEST_TOKEN-} && -n ${GH_TOKEN-} ]]
[[ $(printf '%s' "$PROVEN_RELEASE_PLAN" |sha256sum|cut -d' ' -f1) == "$PLAN" ]]
record=$PWD/out/verified-release/verified.json
echo "$VERIFIED  $record" |sha256sum --strict -c
tag=$GITHUB_REF_NAME
[[ $tag =~ ^sdk-v([0-9]+\.[0-9]+\.[0-9]+)-r([1-9][0-9]*)$ ]]
stem=proven-${BASH_REMATCH[1]}-r${BASH_REMATCH[2]}-x86_64-linux-v3
jq -e --arg rev "$GITHUB_SHA" --arg tag "$tag" --arg anchor "$ANCHOR" --arg cmp "$COMPARISON" \
    --arg run "gh-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" '
    .format=="proven.release.verified.v1" and .intent=="candidate" and
    .source.revision==$rev and .source.runId==$run and .source.ref==("refs/tags/"+$tag) and
    .tag==$tag and .anchorSha256==$anchor and .comparisonSha256==$cmp and (.payload|length)==5
' "$record" >/dev/null
assets=()
for suffix in manifest.json sbom.json tar.zst.part01 tar.zst.part02 sigstore.json; do
    name=$stem.$suffix
    file=$PWD/out/payload/$name
    [[ -f $file && ! -L $file ]]
    pin=$(jq -er --arg name "$name" '.payload[$name]' "$record")
    [[ $pin =~ ^[0-9a-f]{64}$ && $(sha256sum <"$file" |cut -d' ' -f1) == "$pin" ]]
    assets+=("$file")
done
mkdir -m 700 out/publication
confirm_ref() {
    [[ $(gh api "repos/$repo/commits/$tag" --jq .sha) == "$GITHUB_SHA" ]]
}
confirm_release() {
    local stage=$1 draft=$2
    local output="out/publication/$stage.json"
    gh api "repos/$repo/releases/$id" \
        --jq '{id,tag_name,draft,prerelease,html_url,published_at,assets:[.assets[]|{id,name,size,state,digest}]}' > "$output"
    jq -e --slurpfile checked "$record" --arg tag "$tag" --argjson draft "$draft" '
        .tag_name==$tag and .draft==$draft and .prerelease==true and
        (.assets|length)==5 and all(.assets[]; .state=="uploaded" and .size>0 and .size<2147483648) and
        ([.assets[]|{key:.name,value:.digest}]|from_entries)==($checked[0].payload|map_values("sha256:"+.))
    ' "$output" >/dev/null
}
confirm_ref
[[ $(gh api "repos/$repo/releases?per_page=100" --paginate --slurp |
    jq --arg tag "$tag" '[.[][]|select(.tag_name==$tag)]|length') == 0 ]]
gh release create "$tag" -R "$repo" --draft --verify-tag --prerelease --latest=false \
    --title "Proven $tag SDK candidate" \
    --notes "For isolated qualification only. Obtain the reviewed installer, policy and current public trust roots independently before use. The framework and application release gates are still under review." \
    "${assets[@]}"
id=$(gh api "repos/$repo/releases?per_page=100" --paginate --slurp |
    jq -er --arg tag "$tag" '[.[][]|select(.tag_name==$tag and .draft and .prerelease)]|select(length==1)|.[0].id')
[[ $id =~ ^[1-9][0-9]*$ ]]
confirm_ref
confirm_release draft true
gh api -X PATCH "repos/$repo/releases/$id" -F draft=false -F prerelease=true -f make_latest=false --silent
confirm_ref
confirm_release published false
sha256sum out/publication/*.json

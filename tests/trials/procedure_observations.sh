#!/bin/bash
# Inert evidence join for the signed R9 quickstart samples, no guest execution.
set -euo pipefail
proof=docs/observations
d="$proof/ag03-50803165632"
old="$proof/ag03-50568272083"
sdk=docs/evidence/sdk-r9/descriptor.json
sha256sum --strict -c - <<EOF
6e29c29bfef2e01393d884c4ed19f14bb592d4f814e10ee66b4d7bb4df645ed3  $sdk
a9b6409aac1102d720914619dfcd540ac8346dac10f6ac4bef86687f014da179  $FIRST/session.json
6f99db4cf717d0efd41750055803b4be38fcf84c591ce90d2daa5ff0663b04de  $SECOND/session.json
c381f148bde2dd38d6544801905f36846fa4020b396cf213657b70b680006e0a  $old/starter.json
c03411be9fd8117bbc2349db3dd1e4fdde0565f2ed45b1aa0821db3b1889f5d1  $d/ag03.json
EOF
for client in codex claude
do
  digest=$(jq -er --arg key "$client" '.prior.clients[$key]' "$d/ag03.json")
  echo "$digest  $old/$client.json" | sha256sum --strict -c -
done
for lane in build repeat
do
  digest=$(jq -er --arg key "$lane" '.lanes[$key].summarySha256' "$d/ag03.json")
  echo "$digest  $d/$lane.json" | sha256sum --strict -c -
done
jq -es 'length==2 and all(.[]; .status==0 and .sample=="c381f148bde2dd38d6544801905f36846fa4020b396cf213657b70b680006e0a" and
  (.skills|unique)==["proven-add-endpoint","proven-create-app","proven-debug","proven-fix-proof","proven-write-contract"])' \
  "$old/codex.json" "$old/claude.json"
jq -es '.[0] as $orig | length==3 and all(.[1:][]; .starter==$orig.starter and .procedures==$orig.procedures)' \
  "$old/starter.json" "$d/build.json" "$d/repeat.json"
for folder in "$FIRST" "$SECOND"
do
  result="$folder/session.json"
  jq -e --slurpfile kit "$sdk" --slurpfile sample "$d/build.json" '
    $sample[0].starter as $expected |
    .steps[:10] as $s |
    $s[5].runId as $run |
    .exit==0 and .binarySha256==$kit[0].cliSha256 and
    .release.revision==$kit[0].identity.revision and
    .release.archiveSha256==$kit[0].archiveSha256 and
    ($expected|length)==31 and
    ([$s[].name]==["new","dev","build","repeat","check","prove","test","mutate","openapi","report"]) and
    all($s[]; .argv[0]=="/sdk/bin/proven" and (.status==0 or (.name=="dev" and .status == -2))) and
    all($s[1:][]; .cwd=="/work/guest/my-api" and .inputs==$expected and .inputsSha256==.afterInputsSha256) and
    $s[1].live.port==8080 and ($s[1].live.sha256 as $elf | all([2,3,5][]; $s[.].elfSha256==$elf)) and
    ($run|test("^p-[0-9a-f]{32}$")) and
    $s[6].argv[3]==$run and $s[7].envRunId==$run and $s[9].envRunId==$run
  ' "$result"
  jq -r '.steps[:10][] | .stdoutSha256+"  "+.name+"/stdout", .stderrSha256+"  "+.name+"/stderr"' "$result" |
    (cd "$folder" && sha256sum --strict --quiet -c -)
  jq -r '.steps[1].wire|to_entries[] | .value+"  dev/"+.key' "$result" |
    (cd "$folder" && sha256sum --strict --quiet -c -)
  head -n1 "$folder/dev/hello.request" | grep -F 'GET /hello HTTP/1.1'
  head -n1 "$folder/dev/hello.response" | grep -F 'HTTP/1.1 200 OK'
  printf '%s' '{"message":"Hello, world!"}' | cmp - <(tail -n1 "$folder/dev/hello.response")
  jq -es '.[0].runId as $r | length==4 and all(.[]; .runId==$r and .exit==0) and
    all(.[1:][]; .complete==true)' "$folder"/{prove,test,mutate,report}/stdout
  jq -c '[.session,.steps[1].live.sha256,.steps[5].runId]' "$result"
done

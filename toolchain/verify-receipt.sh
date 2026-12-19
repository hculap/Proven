#!/bin/bash -p
# Authenticated compiler lock provenance. Does not authorize an SDK or project.
set -euo pipefail
export PATH=/usr/local/bin:/usr/bin:/bin
[[ $# == 2 ]] || { echo "usage: $0 RECEIPT_DIR TRUSTED_ROOTS" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd -P)"
dir=$(realpath -e -- "$1")
roots=$(realpath -e -- "$2")
rev=7d227fe7ae30882b8ff43da6a2739e0ba9a67d1b
signer=hculap/Proven/.github/workflows/compiler-receipt.yml
ref=refs/heads/feat/proven-native
digest=69803bd86c528fe7d1ef9f6a730bdc26268891f46a91ae5c5059076a50446ada
echo "$digest  $here/compiler.lock.json" | sha256sum --strict --quiet -c -
cmp -- "$here/compiler.lock.json" "$dir/compiler.lock.json"
home=$(mktemp -d)
trap 'rm -rf -- "$home"' EXIT
cd "$home"
env -i HOME="$home" PATH="$PATH" GH_NO_UPDATE_NOTIFIER=1 GH_PROMPT_DISABLED=1 GH_TELEMETRY=0 \
  gh attestation verify "$dir/compiler.lock.json" --repo hculap/Proven \
    --bundle "$dir/compiler.sigstore.json" --custom-trusted-root "$roots" \
    --cert-oidc-issuer https://token.actions.githubusercontent.com \
    --predicate-type https://slsa.dev/provenance/v1 --digest-alg sha256 \
    --deny-self-hosted-runners --signer-workflow "$signer" --signer-digest "$rev" \
    --source-digest "$rev" --source-ref "$ref" --format json >result.json
jq -e --arg sha "$digest" --arg uri "https://github.com/$signer@$ref" '
    type == "array" and length == 1 and (.[0].verificationResult |
        (.verifiedTimestamps|length) > 0 and
        .signature.certificate.sourceRepositoryIdentifier == "1503483368" and
        .signature.certificate.sourceRepositoryOwnerIdentifier == "2321124" and
        .signature.certificate.buildSignerURI == $uri and
        .statement.predicateType == "https://slsa.dev/provenance/v1" and
        (.statement.subject|length) == 1 and .statement.subject[0].name == "compiler.lock.json" and
        .statement.subject[0].digest.sha256 == $sha)
' result.json >/dev/null
cat result.json

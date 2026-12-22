#!/bin/bash
# Follow https://provenapi.org/start.md on a machine with an ordinary
# network. This records what a user sees. It grants no release credit.
set -uo pipefail
umask 077
read -r name pin < "$(dirname "$(realpath "$0")")/attempt.txt"
[[ $name =~ ^proven-trust-r[0-9]+$ && $pin =~ ^[0-9a-f]{64}$ ]] || exit 2
out=$PWD/out/ordinary
mkdir -p "$out" ~/proven-setup ~/.local ~/proven-work
{ uname -a; ip -brief address; free -m; nproc; } > "$out/machine.txt"
step() {
    local label=$1 began rc
    shift
    began=$(date +%s%3N)
    "$@" > "$out/$label.stdout" 2> "$out/$label.stderr"
    rc=$?
    printf '%s\t%s\t%s\n' "$label" "$rc" $(($(date +%s%3N) - began)) | tee -a "$out/steps.tsv"
    head -c 1500 "$out/$label.stdout"
    head -c 1500 "$out/$label.stderr" >&2
    return "$rc"
}
cd ~/proven-setup || exit 6
step trust curl -fsSLO "https://provenapi.org/trust/$name.tar" || exit 6
echo "$pin  $name.tar" | sha256sum --strict -c - || exit 3
tar -xf "$name.tar"
trust=$PWD/$name
(cd "$trust" && sha256sum --strict --quiet -c SHA256SUMS) || exit 3
version=$(jq -er .compatibility.proven "$trust/policy.json")
sequence=$(jq -er .sequence "$trust/policy.json")
tag=sdk-v$version-r$sequence
clean=(env -i PATH=/usr/local/bin:/usr/bin:/bin /bin/bash -p)
step download "${clean[@]}" "$trust/download.sh" "$tag" "$version" "$sequence" "$PWD/download-$tag" || exit 6
step install "${clean[@]}" "$trust/install.sh" install "$trust/policy.json" "$trust/trusted_root.jsonl" \
    "$PWD/download-$tag" "$HOME/.local/proven" || exit 6
export PATH="$HOME/.local/proven/current/bin:$PATH"
cd ~/proven-work || exit 6
step help proven --help
step new proven new hello-proven --json

#!/bin/bash
# Follow https://provenapi.org/start.md on a machine with an ordinary
# network. This records what a user sees. It grants no release credit.
# runbook.sh guide|edits|proof|stops|commands, with the trust kit named in
# attempt.txt. `guide` runs the blocks of the page itself, word for word.
set -uo pipefail
umask 077
part=$1
here=$(dirname "$(realpath "$0")")
read -r name pin site < "$here/attempt.txt"
site=${site:-https://provenapi.org}
[[ $name =~ ^proven-trust-r[0-9]+$ && $pin =~ ^[0-9a-f]{64}$ &&
    $site =~ ^https://([0-9a-f]{24}--proven-framework\.netlify\.app|provenapi\.org)$ ]] || exit 2
out=$PWD/out/ordinary
mkdir -p "$out"
[[ $part == guide ]] || mkdir -p ~/proven-setup ~/.local ~/proven-work
{ uname -a; ip -brief address; free -m; nproc; } > "$out/machine.txt"
[[ $part != guide ]] || exec python3 -IBS "$here/guide.py" "$site" "$out"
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
room() { df --output=avail --block-size=1 ~ | tail -n 1; }
first=$(room)
while room; do sleep 1; done > "$out/free.txt" &
sampler=$!
cd ~/proven-setup || exit 6
step trust curl -fsSLO "$site/trust/$name.tar" || exit 6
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
step help proven --help || exit 6
kill "$sampler"
printf 'disk\t%s\t%s\n' $((first - $(sort -n "$out/free.txt" | head -n 1))) $((first - $(room))) |
    tee -a "$out/steps.tsv" # Bytes at most during the installation, and after it.
# The installation is a private directory, so its programs run from there.
exec python3 -IBS "$here/own_api.py" --sdk "$(realpath "$HOME/.local/proven/current")" \
    --work ~/proven-work --out "$out" --part "$part"

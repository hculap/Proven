#!/bin/bash
# Try Proven on this Linux and keep a record of everything that happened.
#
#   run.sh check      what this machine offers, a few seconds
#   run.sh install    check the trust kit, download 2.3 GB, install the SDK
#   run.sh preview    own endpoints, a mistake, a repair, a complete example
#   run.sh proof      the full proof of Hello behind the preview, then a build
#   run.sh serve      keep Hello running for a look from the host system
#   run.sh stop       end `serve`
#   run.sh report     write REPORT.md and pack the results
#   run.sh all        check, install, preview, proof, report. Exits 1 after a failure.
#
# Run it as an ordinary user. The records go to ~/proven-test and the SDK to
# ~/.local/proven, as in https://provenapi.org/start.md. PATIENCE=10 makes the
# trial wait ten times longer on an emulated processor.
set -uo pipefail
umask 077
export LC_ALL=C.UTF-8
here=$(dirname "$(realpath "$0")")
base=$HOME/proven-test
out=$base/out
installed=$HOME/.local/proven/current
patience=${PATIENCE:-1}
read -r name pin < "$here/kit.txt"
# What the installer and `proven` look for in /proc/cpuinfo. An emulator can have
# a feature and still not name it there, and then both refuse.
features=(avx avx2 bmi1 bmi2 f16c fma movbe abm sse4_2 popcnt cx16 lahf_lm)
mkdir -p "$out" ~/.local

record() { # record LABEL COMMAND... keeps the output, the exit and the time
    local label=$1 began rc
    shift
    began=$(date +%s%3N)
    "$@" > "$out/$label.txt" 2>&1 < /dev/null
    rc=$?
    printf '%s\t%s\t%s\n' "$label" "$rc" $(($(date +%s%3N) - began)) >> "$out/steps.tsv"
    tail -n 25 "$out/$label.txt"
    echo "== $label: exit $rc"
    return "$rc"
}

facts() {
    uname -srm
    grep PRETTY_NAME /etc/os-release
    grep -m1 'model name' /proc/cpuinfo || true
    echo "processors $(nproc)"
    free -m
    df -BG "$HOME"
    echo "kind: $(kind)"
    /lib64/ld-linux-x86-64.so.2 --help 2>&1 | grep -F 'x86-64-v' || echo "no x86-64 loader"
    grep -m1 '^flags' /proc/cpuinfo || echo "no flags in /proc/cpuinfo"
    ip -brief address 2> /dev/null | awk '{print "interface", $1, $2}'
    cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2> /dev/null
    gh version 2>&1 | head -n 1
}

kind() { # Which kind of Linux this is, as far as it can be seen from inside.
    if grep -qi microsoft /proc/version; then
        echo "WSL $(grep -qi 'wsl2\|WSL2' /proc/version && echo 2 || echo '1 or 2')"
    elif grep -qi rosetta /proc/self/maps 2> /dev/null || [[ -e /proc/sys/fs/binfmt_misc/rosetta ]]; then
        echo "a container on Rosetta"
    elif [[ -e /.dockerenv ]]; then
        echo "a container, kernel $(uname -r)"
    else
        echo "a machine of its own"
    fi
}

missing() { # The same checks as step 1 of the public guide.
    [[ $(uname -sm) == "Linux x86_64" ]] || echo "Linux x86_64, this is $(uname -sm)"
    [[ $(/lib64/ld-linux-x86-64.so.2 --help 2> /dev/null) == *'x86-64-v3 (supported, searched)'* ]] ||
        echo "a processor with x86-64-v3 and AVX2"
    local flag
    for flag in "${features[@]}"; do
        [[ " $(grep -m1 '^flags' /proc/cpuinfo) " == *" $flag "* ]] || echo "the feature $flag in /proc/cpuinfo"
    done
    test -x /usr/bin/kill || echo "/usr/bin/kill"
    local c
    for c in gh jq tar zstd sha256sum find awk flock nproc realpath cmp sort locale cat chmod cp cut \
        date dirname grep ln mkdir mktemp mv od pgrep ps rm sed sleep stat timeout tr whoami curl python3; do
        PATH=/usr/local/bin:/usr/bin:/bin command -v "$c" > /dev/null || echo "the command $c"
    done
    [[ $(gh attestation verify --help 2>&1) == *--signer-digest* ]] || echo "a newer GitHub CLI"
    [[ $(env -i LC_ALL=C.UTF-8 PATH=/usr/bin:/bin locale charmap) == UTF-8 ]] || echo "the locale C.UTF-8"
    [[ $(id -u) != 0 ]] || echo "an ordinary user, this is root"
    (($(df -B1 --output=avail "$HOME" | tail -n 1) > 26 * 10 ** 9)) || [[ -e $installed ]] || echo "26 GB of free disk"
    curl -s -o /dev/null --max-time 2 http://127.0.0.1:8080/
    [[ $? == 7 ]] || echo "a free port 8080"
}

check() {
    facts > "$out/machine.txt" 2>&1
    missing > "$out/missing.txt"
    cat "$out/machine.txt"
    if [[ -s $out/missing.txt ]]; then
        sed 's/^/MISSING: /' "$out/missing.txt"
        return 3
    fi
    echo "CHECK OK"
}

install() {
    if [[ -x $installed/bin/proven ]]; then
        echo "already installed"
        return 0
    fi
    local trust=$base/$name version sequence tag first free sampler
    (cd "$here" && echo "$pin  $name.tar" | sha256sum --strict -c -) || return 3
    tar -xf "$here/$name.tar" -C "$base" && (cd "$trust" && sha256sum --strict --quiet -c SHA256SUMS) || return 3
    version=$(jq -er .compatibility.proven "$trust/policy.json")
    sequence=$(jq -er .sequence "$trust/policy.json")
    tag=sdk-v$version-r$sequence
    first=$(df -B1 --output=avail "$HOME" | tail -n 1)
    while df -B1 --output=avail "$HOME" | tail -n 1; do sleep 1; done > "$out/free.log" &
    sampler=$!
    record download env -i PATH=/usr/local/bin:/usr/bin:/bin /bin/bash -p "$trust/download.sh" \
        "$tag" "$version" "$sequence" "$base/download-$tag" &&
        record install env -i PATH=/usr/local/bin:/usr/bin:/bin /bin/bash -p "$trust/install.sh" \
            install "$trust/policy.json" "$trust/trusted_root.jsonl" "$base/download-$tag" "$HOME/.local/proven" &&
        record help "$installed/bin/proven" --help
    local rc=$?
    kill "$sampler"
    free=$(sort -n "$out/free.log" | head -n 1)
    echo "disk at most $((first - free)), afterwards $((first - $(df -B1 --output=avail "$HOME" | tail -n 1)))" |
        tee "$out/disk.txt"
    # A failed download keeps its directory, and the downloader refuses to reuse it.
    if ((rc == 0)); then rm -r "$base/download-$tag"; else mv "$base/download-$tag" "$base/failed-$(date +%s)"; fi
    return "$rc"
}

trial() { # trial PART LABEL runs one part of own_api.py on fresh projects
    local work=$base/work-$2
    rm -rf "$work" "$out/$2"
    mkdir -p "$work" "$out/$2"
    record "$2" python3 -IBS "$here/toolchain/ordinary/own_api.py" --sdk "$(realpath "$installed")" \
        --work "$work" --out "$out/$2" --part "$1" --patience "$patience"
}

serve() {
    export PATH="$installed/bin:$PATH"
    local work=$base/work-serve dev relay=
    rm -rf "$work" "$base/stop"
    mkdir -p "$work"
    (cd "$work" && proven new hello) && cd "$work/hello" || {
        echo "FAILED to create a project"
        return 5
    }
    proven dev --json > "$out/serve.jsonl" 2>&1 &
    dev=$!
    # A container cannot publish a port of its own loopback address.
    if command -v socat > /dev/null; then
        socat TCP-LISTEN:8090,fork,reuseaddr TCP:127.0.0.1:8080 2> /dev/null &
        relay=$!
    fi
    local i
    for ((i = 0; i < 300 * patience; i++)); do
        curl --noproxy '*' -fsS http://127.0.0.1:8080/hello 2> /dev/null && break
        sleep 1
    done
    echo
    ((i < 300 * patience)) || echo "FAILED to answer, see serve.jsonl"
    echo "READY for a look from the host system, for 20 minutes or until run.sh stop"
    for ((i = 0; i < 1200; i++)); do
        [[ -e $base/stop ]] && break
        sleep 1
    done
    kill "$dev" $relay
    wait "$dev"
    echo "SERVED"
}

case ${1:-} in
    check | install | serve) "$1" ;;
    preview) trial edits preview ;;
    proof) trial proof proof ;;
    stop) touch "$base/stop" ;;
    report) exec python3 -IBS "$here/report.py" "$here" "$base" ;;
    all)
        failed=0
        if check && install; then
            trial edits preview || failed=1
            trial proof proof || failed=1
        else
            failed=1
        fi
        python3 -IBS "$here/report.py" "$here" "$base"
        exit "$failed"
        ;;
    *)
        sed -n '2,17p' "$0"
        exit 2
        ;;
esac

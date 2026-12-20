#!/bin/bash -p
# Obtain this installer, the verification policy, gh and fresh public roots
# independently of the untrusted release directory. Never run SDK code here.
set -euo pipefail
export PATH=/usr/local/bin:/usr/bin:/bin LC_ALL=C.UTF-8 TZ=UTC
unset CDPATH TAR_OPTIONS ZSTD_CLEVEL ZSTD_NBTHREADS
umask 077

repository=hculap/Proven
workflow=hculap/Proven/.github/workflows/release.yml
target=x86_64-linux-v3

refuse() { printf 'REFUSED %s\n' "$*" >&2; exit 3; }
unavailable() { printf 'UNAVAILABLE %s\n' "$*" >&2; exit 6; }
hash_file() { sha256sum -- "$1" | cut -d' ' -f1; }
file_copy() {
    [[ -f $1 && ! -L $1 ]] || refuse "missing or indirect input $1"
    cp --reflink=auto -- "$1" "$2"
}
direct_dir() {
    [[ -d $1 && ! -L $1 && $(realpath -e -- "$1") == "$1" ]] || refuse "indirect directory $1"
}
host_profile() {
    [[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || refuse 'incompatible architecture'
    grep -qw avx2 /proc/cpuinfo || refuse 'AVX2 unavailable'
    # The system loader's hwcaps check accounts for OS support as well as CPUID.
    /lib64/ld-linux-x86-64.so.2 --help | grep -F 'x86-64-v3 (supported, searched)' >/dev/null ||
        refuse 'x86-64-v3 unavailable'
}
load_policy() {
    jq -e -s '
        def sha: type == "string" and test("^[0-9a-f]{64}$");
        def rev: type == "string" and test("^[0-9a-f]{40}$");
        def version: type == "string" and test("^(0|[1-9][0-9]{0,8})([.](0|[1-9][0-9]{0,8})){2}$");
        length == 1 and (.[0] |
            .format == "proven.verification.v1" and
            (.trustedRootSha256 | sha) and (.sourceRevision | rev) and (.signerRevision | rev) and
            (.sourceRef | test("^refs/(heads|tags)/[A-Za-z0-9_./-]+$")) and
            (.sequence | type == "number" and . > 0 and . <= 9007199254740991 and . == floor) and
            (.compilerSha256 | sha) and (.bazelSha256 | sha) and (.bootstrapLockSha256 | sha) and
            (.compatibility | .sdkFormat == 1 and (.proven|version) and
                (.target|type) == "string" and (.rattleRevision|rev) and .anttRevision == .rattleRevision and
                (.bazel|version) and (.zig|version) and (.llvm|version) and
                (.rust|test("^nightly-[0-9]{4}-[0-9]{2}-[0-9]{2}$"))))
    ' "$policy" >/dev/null || refuse 'invalid verification policy'
    [[ $(hash_file "$roots") == "$(jq -er .trustedRootSha256 "$policy")" ]] || refuse 'untrusted root digest'
    version=$(jq -er .compatibility.proven "$policy")
    sequence=$(jq -er '.sequence|tostring' "$policy")
    name=proven-$version-r$sequence-$target
    [[ $(jq -er .compatibility.target "$policy") == "$target" ]] || refuse 'unsupported target'
    ref=refs/tags/sdk-v$version-r$sequence
    [[ $(jq -er .sourceRef "$policy") == "$ref" ]] || refuse 'source tag and package version disagree'
}

verify_signature() {
    local manifest=$1 bundle=$2 result=$3
    # Deliberately isolate gh from developer logins, aliases, extensions,
    # credentials and update checks. Only the operator's root file is used.
    (cd -- "$scratch/home" && env -i HOME="$scratch/home" PATH="$PATH" GH_NO_UPDATE_NOTIFIER=1 GH_PROMPT_DISABLED=1 GH_TELEMETRY=0 \
        gh attestation verify "$manifest" --repo "$repository" \
        --bundle "$bundle" --custom-trusted-root "$roots" --deny-self-hosted-runners \
        --cert-oidc-issuer https://token.actions.githubusercontent.com \
        --predicate-type https://slsa.dev/provenance/v1 --digest-alg sha256 \
        --signer-workflow "$workflow" --signer-digest "$(jq -er .signerRevision "$policy")" \
        --source-digest "$(jq -er .sourceRevision "$policy")" --source-ref "$ref" \
        --format json >"$result") || refuse 'signature or signer identity'
    jq -e --arg sha "$(hash_file "$manifest")" --arg uri "https://github.com/$workflow@$ref" \
        --arg subject "$name.manifest.json" '
        type == "array" and length == 1 and (.[0].verificationResult |
            (.verifiedTimestamps|length) > 0 and
            .signature.certificate.sourceRepositoryIdentifier == "1503483368" and
            .signature.certificate.sourceRepositoryOwnerIdentifier == "2321124" and
            .signature.certificate.buildSignerURI == $uri and
            .statement.predicateType == "https://slsa.dev/provenance/v1" and
            (.statement.subject|length) == 1 and .statement.subject[0].name == $subject and
            .statement.subject[0].digest.sha256 == $sha)
    ' "$result" >/dev/null || refuse 'verified subject or repository identity'
}

verify_manifest() {
    local manifest=$1
    # One deterministic document. This also rejects duplicate JSON keys.
    jq -cS . "$manifest" | cmp -s - "$manifest" || refuse 'noncanonical release manifest'
    jq -e -s --arg name "$name" --arg repository "$repository" --arg workflow "$workflow" \
        --slurpfile approved "$policy" '
        def sha: type == "string" and test("^[0-9a-f]{64}$");
        def positive: type == "number" and . > 0 and . == floor and . <= 9007199254740991;
        def asset($suffix): .file == ($name + $suffix) and (.bytes | positive) and (.sha256 | sha);
        $approved[0] as $p | length == 1 and (.[0] |
            .format == "proven.release.v1" and .package == $name and .sequence == $p.sequence and
            .source.repository == $repository and .source.workflow == $workflow and
            .source.revision == $p.sourceRevision and .source.ref == $p.sourceRef and
            (.source.run|positive) and (.source.attempt|positive) and
            .compatibility == $p.compatibility and .origin.sourceRevision == $p.sourceRevision and
            .origin.version == $p.compatibility.proven and .origin.rattleRevision == $p.compatibility.rattleRevision and
            .origin.compilerSha256 == $p.compilerSha256 and .origin.bazelSha256 == $p.bazelSha256 and
            .origin.bootstrapLockSha256 == $p.bootstrapLockSha256 and (.origin.bootstrapRun|positive) and
            (.origin.cargoLockSha256 | sha) and (.cliSha256|sha) and (.sdkLockSha256|sha) and
            (.archive | asset(".tar.zst") and (.layoutSha256|sha) and (.members|positive)) and
            (.sbom | asset(".sbom.json")) and .runtime == "share/runtime" and .starter == "share/templates/hello" and
            .locks["share/locks/compiler.lock.json"] == $p.bootstrapLockSha256 and
            .locks["share/locks/Cargo.lock"] == .origin.cargoLockSha256 and
            (.notices.LICENSE|sha) and (.notices.NOTICE|sha))
    ' "$manifest" >/dev/null || refuse 'manifest identity or compatibility'
}

verify_asset() {
    local file=$1 field=$2
    [[ $(stat -c %s -- "$file") == "$(jq -er ".$field.bytes" "$manifest")" &&
       $(hash_file "$file") == "$(jq -er ".$field.sha256" "$manifest")" ]] || refuse "$field bytes"
}

check_abi() {
    local header
    for file in "$@"; do
        header=$(od -An -tx1 -N24 -- "$file" | tr -d '[:space:]')
        [[ $header =~ ^7f454c46020101[0-9a-f]{18}0[23]003e0001000000$ ]] || refuse 'incompatible ELF target'
    done
}

# Accept exactly the normalized GNU tar grammar emitted by assemble.py.
# Tar displays escaped controls. Reject backslashes, whitespace, duplicate
# names, privileged modes, hard links and links used as parent directories.
archive_layout() {
    tar --zstd --list --verbose --numeric-owner --quoting-style=escape --file "$1" |
    awk '
        function invalid() { failed=1; exit 1 }
        function clean(s) {
            return s != "" && s !~ /[[:space:][:cntrl:]\\]/ && s !~ /^[-\/]/ &&
                   s !~ /\/\// && s !~ /\/$/ && s !~ /(^|\/)(\.|\.\.|\.git)(\/|$)/
        }
        function parent(s) { if (!sub(/\/[^/]*$/, "", s)) return ""; return s }
        {
            if ($2!="0/0" || $3!~/^[0-9]+$/ || $4!="1970-01-01" || $5!="00:00") invalid()
            path=$6; target="-"
            if ($1=="drwxr-xr-x" && sub(/\/$/, "", path)) kind="d"
            else if ($1=="-r--r--r--") kind="f"
            else if ($1=="-r-xr-xr-x") kind="x"
            else if ($1=="lrwxrwxrwx" && $7=="->") kind="l"
            else invalid()
            if ((kind=="l" ? NF!=8 : NF!=6) || !clean(path) || path in types) invalid()
            base=parent(path)
            if (base!="" && types[base]!="d") invalid()
            types[path]=kind
            if (kind=="l") {
                target=$8; rel=target
                while (sub(/^\.\.\//,"",rel)) { if (base=="") invalid(); base=parent(base) }
                if (!clean(rel)) invalid()
                links[path]=(base=="" ? "" : base "/") rel
            }
            printf "%s\t%s\t%s\n",kind,path,target
        }
        END {
            if (failed || NR==0) exit 1
            for (p in links) {
                dest=p
                while (dest in links) {
                    if (visited[dest]==p) invalid()
                    visited[dest]=p
                    dest=links[dest]
                }
                if (!(dest in types)) invalid()
            }
        }
    '
}

disk_layout() {
    (cd -- "$1" && find . -mindepth 1 -printf '%y\t%m\t%P\t%l\n') |
    awk -F '\t' '
        NF != 4 { exit 1 }
        $1=="d" && $2=="755" { print "d\t" $3 "\t-"; next }
        $1=="l" && $2=="777" { print "l\t" $3 "\t" $4; next }
        $1=="f" && $2=="555" { print "x\t" $3 "\t-"; next }
        $1=="f" && $2=="444" { print "f\t" $3 "\t-"; next }
        { exit 1 }
    ' | LC_ALL=C sort
}

verify_tree() {
    local sdk=$1 lock=$1/sdk.lock.json
    LC_ALL=C sort "$scratch/layout" >"$scratch/expected"
    disk_layout "$sdk" >"$scratch/actual" || refuse 'extracted tree metadata'
    cmp -s "$scratch/expected" "$scratch/actual" || refuse 'archive and extracted tree differ'
    for file in sdk.lock.json bin/proven bin/proven-prepare bin/bazel lib/upstream/rattle/build/rattle; do
        [[ -f $sdk/$file && ! -L $sdk/$file ]] || refuse "missing or indirect $file"
    done
    [[ $(hash_file "$lock") == "$(jq -er .sdkLockSha256 "$manifest")" ]] || refuse 'SDK inventory digest'
    jq -er -s --slurpfile signed "$manifest" '
        $signed[0] as $m | if length != 1 then error("multiple inventories") else .[0] end |
        .entries as $e |
        if .format != 1 or .target != $m.compatibility.target or .origin != $m.origin or
           $e["sdk.lock.json"] != null or $e["bin/proven"] != null or
           $e["lib/upstream/rattle/build/rattle"].sha256 != .origin.compilerSha256 or
           $e["bin/bazel"].sha256 != .origin.bazelSha256 or
           $e[$m.runtime].kind != "directory" or $e[$m.starter].kind != "directory" or
           (($m.notices + $m.locks) | to_entries | any(. as $row | $e[$row.key].sha256 != $row.value))
        then error("inconsistent SDK inventory") else . end |
        (($e|to_entries[]), {"key":"bin/proven","value":{"kind":"file","executable":true,"sha256":$m.cliSha256}},
         {"key":"sdk.lock.json","value":{"kind":"file","executable":false,"sha256":$m.sdkLockSha256}}) |
        .value as $v | if $v.kind == "directory" then ["d", .key, "-"]
        elif $v.kind == "link" then ["l", .key, $v.target]
        elif $v.kind == "file" and ($v.executable|type) == "boolean" and ($v.sha256|test("^[0-9a-f]{64}$"))
        then [(if $v.executable then "x" else "f" end), .key, $v.sha256]
        else error("invalid inventory entry") end | @tsv
    ' "$lock" >"$scratch/inventory" || refuse 'SDK inventory contents'
    # Before passing filenames to sha256sum, compare every name and link to
    # the safe archive graph. Only regular files can enter the checksum list.
    awk -F '\t' 'BEGIN {OFS="\t"} $1=="x" || $1=="f" {$3="-"} {print}' "$scratch/inventory" |
        LC_ALL=C sort >"$scratch/locked"
    cmp -s "$scratch/locked" "$scratch/expected" || refuse 'SDK inventory membership or links'
    awk -F '\t' '$1=="x" || $1=="f" {print $3 "  " $2}' "$scratch/inventory" >"$scratch/checksums"
    (cd -- "$sdk" && sha256sum --strict --quiet -c "$scratch/checksums") || refuse 'installed file digest'
    [[ -x $sdk/bin/proven && -x $sdk/bin/proven-prepare && -x $sdk/bin/bazel && -x $sdk/lib/upstream/rattle/build/rattle ]] ||
        refuse 'missing executable permission'
}

check_update() {
    local prefix=$1 old previous generation receipt
    direct_dir "$prefix"
    direct_dir "$prefix/releases"
    [[ -O $prefix && $(stat -c %a -- "$prefix") == 700 && -L $prefix/current ]] || refuse 'unmanaged prefix'
    old=$(readlink -- "$prefix/current")
    [[ $old =~ ^releases/(proven-([0-9]+\.[0-9]+\.[0-9]+)-r([1-9][0-9]*)-x86_64-linux-v3)/sdk$ ]] ||
        refuse 'untrusted active link'
    previous=${BASH_REMATCH[1]}
    direct_dir "$prefix/releases/$previous"
    direct_dir "$prefix/releases/$previous/sdk"
    [[ $(realpath -e -- "$prefix/current") == "$prefix/$old" ]] || refuse 'escaping active link'
    find "$prefix" -type l -print0 | xargs -0 -r realpath -ez -- |
        while IFS= read -r -d '' resolved; do
            [[ $resolved == "$prefix/"* ]] || exit 1
        done || refuse 'escaping or unresolved installed link'
    # A pointer to an older generation must not allow a replay of a newer one.
    for generation in "$prefix"/releases/*; do
        direct_dir "$generation"
        receipt=$generation/manifest.json
        [[ -f $receipt && ! -L $receipt ]] || refuse 'indirect installed receipt'
        jq -es --arg tag "${generation##*/}" --slurpfile candidate "$manifest" '
            $candidate[0] as $new | length == 1 and (.[0] | .package == $tag and
            .package == ("proven-" + .compatibility.proven + "-r" + (.sequence|tostring) + "-x86_64-linux-v3") and
            (.sequence | type == "number" and . > 0 and . == floor and . < $new.sequence) and
            (.compatibility.proven | split(".") | map(tonumber)) <=
               ($new.compatibility.proven | split(".") | map(tonumber)) and
            .archive.sha256 != $new.archive.sha256)
        ' "$receipt" >/dev/null || refuse 'downgrade or stale update'
    done
    [[ ! -e $prefix/releases/$name && ! -L $prefix/releases/$name ]] || refuse 'release already present'
    [[ $(stat -c %d -- "$prefix/releases") == "$(stat -c %d -- "$scratch")" &&
       $(stat -c %d -- "$prefix") == "$(stat -c %d -- "$scratch")" ]] || refuse 'non-atomic mount boundary'
}

activate() {
    local mode=$1 prefix=$2
    if [[ $mode == install ]]; then
        [[ ! -e $prefix && ! -L $prefix ]] || refuse 'installation prefix occupied'
        mkdir -m 700 -- "$scratch/new" "$scratch/new/releases"
        mv -T -- "$scratch/candidate" "$scratch/new/releases/$name"
        ln -s -- "releases/$name/sdk" "$scratch/new/current"
        mv -Tn -- "$scratch/new" "$prefix"
        [[ ! -d $scratch/new ]] || refuse 'installation prefix occupied'
    else
        check_update "$prefix"
        ln -s -- "releases/$name/sdk" "$scratch/next"
        mv -Tn -- "$scratch/candidate" "$prefix/releases/$name"
        [[ ! -d $scratch/candidate ]] || refuse 'update destination occupied'
        # Same-filesystem rename replaces only the active link. Retain the
        # complete previous generation. No fallible verification follows.
        if ! mv -Tf -- "$scratch/next" "$prefix/current"; then
            mv -T -- "$prefix/releases/$name" "$scratch/candidate"
            unavailable 'atomic switch failed'
        fi
    fi
}

cleanup() {
    # Only the private, randomly created sibling of the trusted prefix.
    if [[ -n ${scratch:-} && -d $scratch && ! -L $scratch ]]; then rm -rf -- "$scratch"; fi
}

main() {
    if [[ $# != 5 || ( $1 != install && $1 != update ) ]]; then
        printf 'Usage: install.sh install|update POLICY ROOTS DOWNLOADS PREFIX\n' >&2
        exit 2
    fi
    local mode=$1 approved=$2 public_roots=$3 downloads=$4 prefix=$5 parent archive bill bundle result
    [[ -x /usr/bin/kill ]] || unavailable "required host tool /usr/bin/kill"
    for cmd in gh jq tar zstd sha256sum find awk flock nproc realpath cmp sort locale \
        cat chmod cp cut date dirname grep ln mkdir mktemp mv od pgrep ps rm sed sleep stat timeout tr whoami; do
        command -v "$cmd" >/dev/null || unavailable "required host tool $cmd"
    done
    [[ $(env -i LC_ALL=C.UTF-8 PATH=/usr/bin:/bin locale charmap) == UTF-8 ]] ||
        unavailable 'the development verifier requires glibc locale C.UTF-8'
    [[ $prefix == /* && $prefix != / && $(realpath -m -- "$prefix") == "$prefix" ]] ||
        refuse 'use an absolute physical prefix'
    parent=$(dirname -- "$prefix")
    direct_dir "$parent"
    direct_dir "$downloads"
    [[ $(realpath -e -- "$approved") == "$approved" && $(realpath -e -- "$public_roots") == "$public_roots" &&
       $approved != "$downloads/"* && $public_roots != "$downloads/"* &&
       $prefix != "$downloads" && $prefix != "$downloads/"* && $downloads != "$prefix/"* &&
       $approved != "$prefix/"* && $public_roots != "$prefix/"* ]] || refuse 'independent trust inputs required'
    exec {mutex}<"$parent"
    flock -n "$mutex" || unavailable 'installation already active'
    scratch=$(mktemp -d -- "$parent/.proven-install.XXXXXXXX")
    trap cleanup EXIT
    trap 'exit 6' INT HUP TERM
    mkdir -- "$scratch/home" "$scratch/candidate"
    policy=$scratch/policy.json
    roots=$scratch/roots.jsonl
    file_copy "$approved" "$policy"
    file_copy "$public_roots" "$roots"
    load_policy
    manifest=$scratch/$name.manifest.json
    bundle=$scratch/candidate/sigstore.json
    result=$scratch/candidate/verification.json
    file_copy "$downloads/$name.manifest.json" "$manifest"
    file_copy "$downloads/$name.sigstore.json" "$bundle"
    verify_signature "$manifest" "$bundle" "$result"
    mv -- "$manifest" "$scratch/candidate/manifest.json"
    manifest=$scratch/candidate/manifest.json
    verify_manifest "$manifest"
    host_profile
    if [[ $mode == update ]]; then check_update "$prefix"; fi
    bill=$scratch/candidate/sbom.json
    file_copy "$downloads/$name.sbom.json" "$bill"
    verify_asset "$bill" sbom
    jq -es --arg version "$version" 'length == 1 and (.[0] | .bomFormat == "CycloneDX" and
       .specVersion == "1.6" and .metadata.component.version == $version and (.components|length) > 0)' \
        "$bill" >/dev/null || refuse 'SBOM format or version'
    archive=$scratch/archive.tar.zst
    file_copy "$downloads/$name.tar.zst" "$archive"
    verify_asset "$archive" archive
    archive_layout "$archive" >"$scratch/layout" 2>"$scratch/warnings" || refuse 'unsafe archive'
    [[ ! -s $scratch/warnings && $(hash_file "$scratch/layout") == "$(jq -er .archive.layoutSha256 "$manifest")" &&
       $(wc -l <"$scratch/layout") == "$(jq -er .archive.members "$manifest")" ]] || refuse 'archive layout'
    mkdir -- "$scratch/candidate/sdk"
    tar --zstd --extract --file "$archive" --directory "$scratch/candidate/sdk" --keep-old-files \
        --no-same-owner --same-permissions --no-acls --no-xattrs --no-selinux || refuse 'archive extraction'
    verify_tree "$scratch/candidate/sdk"
    check_abi "$scratch/candidate/sdk/"{bin/proven,bin/proven-prepare,bin/bazel,lib/upstream/rattle/build/rattle}
    printf '%s\n' "$(hash_file "$policy")" >"$scratch/candidate/policy.sha256"
    activate "$mode" "$prefix"
    printf '%s\n' "$prefix/current/bin/proven"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi

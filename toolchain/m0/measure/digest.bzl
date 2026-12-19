"""Exercise Bazel directory recording on an ordinary file hash operation."""

def _inspect(ctx):
    tree = ctx.actions.declare_directory("digests")
    ctx.actions.run_shell(
        inputs = [ctx.file.src],
        outputs = [tree],
        mnemonic = "GatherDigest",
        env = {"GLIBC_TUNABLES": "glibc.malloc.top_pad=67108864:glibc.malloc.hugetlb=1:glibc.malloc.tcache_count=1000"},
        arguments = [ctx.file.src.path, tree.path],
        command = 'set -eu; mkdir -p "$2/file"; sha256sum "$1" > "$2/file/input.sha256"; cp "$1" "$2/source"',
    )
    out = ctx.actions.declare_file("observed.sha256")
    ctx.actions.run_shell(
        inputs = [tree],
        outputs = [out],
        mnemonic = "ReadDigest",
        arguments = [tree.path, out.path],
        command = 'set -eu; sha256sum "$1/source" > "$2"',
    )
    return [DefaultInfo(files = depset([out]))]

inspect_tree = rule(
    implementation = _inspect,
    attrs = {"src": attr.label(allow_single_file = True)},
)

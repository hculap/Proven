#!/bin/bash
set -euo pipefail
source "$(dirname "$0")/zig.env"
test ! -e zig.tar.xz
curl --proto '=https' --proto-redir '=https' -fsSL --retry 4 "$ZIG_URL" -o zig.tar.xz
echo "$ZIG_SHA256  zig.tar.xz" | tee evidence/sdk-zig.sha256 | sha256sum --strict -c

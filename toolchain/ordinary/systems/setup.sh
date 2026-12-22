#!/bin/bash
# Prepare a fresh Ubuntu 24.04 for run.sh: packages, the GitHub CLI, an ordinary
# user `tester` and a copy of this folder in /home/tester/kit. Run it as root.
# `setup.sh container` also installs a relay, because a container cannot publish
# a port of its own loopback address.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
export DEBIAN_FRONTEND=noninteractive
wanted=(ca-certificates curl jq zstd procps python3 iproute2 util-linux)
[[ ${1:-} != container ]] || wanted+=(socat)
apt-get update -qq
apt-get install -qq --yes --no-install-recommends "${wanted[@]}" > /dev/null
# The GitHub CLI of the distribution is too old to check the signature of the SDK.
install -d -m 755 /etc/apt/keyrings
curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg \
    -o /etc/apt/keyrings/githubcli-archive-keyring.gpg
chmod 644 /etc/apt/keyrings/githubcli-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" \
    > /etc/apt/sources.list.d/github-cli.list
apt-get update -qq
apt-get install -qq --yes --no-install-recommends gh > /dev/null
id tester > /dev/null 2>&1 || useradd --shell /bin/bash tester
install -d -m 750 -o tester -g tester /home/tester
rm -rf /home/tester/kit
cp -r "$here" /home/tester/kit
chown -R tester:tester /home/tester/kit
gh version | head -n 1
echo "SETUP OK"

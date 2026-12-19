#!/bin/bash
# Keep the network-enabled download separate from installation and assessment.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
source "$repo/toolchain/pins.env"
work=$(realpath "$1")
[[ $(python3 -I -c 'import platform; print(platform.python_version())') == "$PYTHON" ]]
locked=$repo/tests/contract/requirements.lock
cd "$work"
mkdir -p evidence
case "$2" in
  fetch)
    test ! -e validator && test ! -e wheels || exit 6
    /usr/bin/python3 -I -m venv validator
    PIP_CONFIG_FILE=/dev/null validator/bin/python -I -m pip \
      --isolated --disable-pip-version-check --no-cache-dir download \
      --index-url https://pypi.org/simple --require-hashes --only-binary=:all: \
      --dest wheels --requirement "$locked" 2>&1 | tee evidence/wheels.log
    sha256sum wheels/*.whl > evidence/wheels.sha256
    ;;
  install)
    sha256sum -c evidence/wheels.sha256
    validator/bin/python -IB -m pip --isolated --disable-pip-version-check \
      --no-cache-dir install --no-index --find-links wheels --require-hashes \
      --only-binary=:all: --requirement "$locked" 2>&1 | tee evidence/install.log
    validator/bin/python -IB -m pip check
    validator/bin/python -IB -m pip --disable-pip-version-check list --format=json > evidence/environment.json
    validator/bin/python -IB "$repo/tests/contract/test_oracles.py" -v 2>&1 | tee evidence/contract-selftest.log
    validator/bin/python -IB "$repo/tests/wire/test_offline.py" -v 2>&1 | tee evidence/wire-selftest.log
    validator/bin/python -IB "$repo/tests/cli/test_transcripts.py" -v 2>&1 | tee evidence/cli-selftest.log
    validator/bin/python -IB "$repo/tests/policy/test_check.py" -v 2>&1 | tee evidence/policy-selftest.log
    validator/bin/python -IB "$repo/tests/general/test_offline.py" -v 2>&1 | tee evidence/general-selftest.log
    validator/bin/python -IB "$repo/tests/general/pinned_controls.py" -v 2>&1 | tee evidence/general-schema-selftest.log
    validator/bin/python -IB "$repo/tests/sdk/test_sdk.py" -v 2>&1 | tee evidence/sdk-selftest.log
    validator/bin/python -IB "$repo/tests/wire/oracle.py" > evidence/witnesses.json
    ;;
  *) exit 2 ;;
esac

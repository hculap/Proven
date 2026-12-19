#!/bin/bash
# Keep the fixture preflight on exactly the same guest path as the rehearsal.
set -euo pipefail
exec /bin/bash "$(dirname "$0")/controller.sh" preflight "$@"

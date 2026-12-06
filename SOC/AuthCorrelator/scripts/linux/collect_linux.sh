#!/usr/bin/env bash
set -euo pipefail

project="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
interpreter="${AUTHCORRELATOR_PYTHON:-$project/.venv/bin/python}"
if [[ ! -x "$interpreter" && -z "${AUTHCORRELATOR_PYTHON:-}" ]]; then
    interpreter=python3
fi
export PYTHONPATH="$project${PYTHONPATH:+:$PYTHONPATH}"
exec "$interpreter" -X utf8 -m authcorrelator.collect_linux "$@"

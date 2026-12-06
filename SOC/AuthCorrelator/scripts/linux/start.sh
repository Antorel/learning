#!/usr/bin/env bash
set -euo pipefail

project="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
interpreter="$project/.venv/bin/python"
if [[ ! -x "$interpreter" ]]; then
    printf '%s\n' 'Виртуальное окружение отсутствует. Запустите scripts/linux/setup.sh --online или --wheelhouse КАТАЛОГ.' >&2
    exit 1
fi

cd -- "$project"
if [[ "${1:-}" == "--core-only" ]]; then
    exec "$interpreter" -m authcorrelator.healthcheck "$@"
fi
exec "$interpreter" -X utf8 -m authcorrelator.launch "$@"

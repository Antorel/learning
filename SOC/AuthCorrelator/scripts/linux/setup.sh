#!/usr/bin/env bash
set -euo pipefail

project="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
interpreter="$project/.venv/bin/python"
bootstrap_python="${AUTHCORRELATOR_PYTHON:-python3}"
version_check='import sys; sys.exit(int(sys.version_info < (3, 11)))'
usage() {
    printf '%s\n' \
        'Онлайн через PyPI: bash scripts/linux/setup.sh --online' \
        'Офлайн из колёс: bash scripts/linux/setup.sh --wheelhouse КАТАЛОГ'
}

case "${1:-}" in
    --help|-h) usage; exit 0 ;;
    --online)
        if (( $# != 1 )); then usage >&2; exit 2; fi
        pip_source=(--index-url https://pypi.org/simple)
        source_hint='Проверьте доступ к https://pypi.org и https://files.pythonhosted.org из гостя.'
        ;;
    --wheelhouse)
        if (( $# != 2 )); then usage >&2; exit 2; fi
        if [[ ! -d "$2" ]]; then
            printf '%s\n' "Каталог колёс недоступен: $2" >&2
            exit 2
        fi
        wheelhouse="$(cd -- "$2" && pwd)"
        pip_source=(--no-index --only-binary=:all: --find-links "$wheelhouse")
        source_hint='Проверьте, что каталог содержит все колёса для версии Python и архитектуры Kali.'
        ;;
    *) usage >&2; exit 2 ;;
esac

if [[ ! -x "$interpreter" ]]; then
    "$bootstrap_python" -c "$version_check" || {
        printf '%s\n' 'Требуется Python 3.11 или новее.' >&2
        exit 1
    }
    "$bootstrap_python" -m venv "$project/.venv"
fi
"$interpreter" -c "$version_check" || {
    printf '%s\n' 'В .venv требуется Python 3.11 или новее.' >&2
    exit 1
}
if ! "$interpreter" -m pip --version >/dev/null; then
    printf '%s\n' 'В .venv отсутствует pip. Проверьте python3-venv и восстановите окружение.' >&2
    exit 1
fi
if ! PIP_CONFIG_FILE=/dev/null "$interpreter" -m pip --isolated --disable-pip-version-check \
    install "${pip_source[@]}" -r "$project/requirements.txt"; then
    printf '%s\n' "$source_hint" >&2
    exit 1
fi
"$interpreter" -m pip --isolated --disable-pip-version-check check

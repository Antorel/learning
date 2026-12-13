#!/usr/bin/env bash
# Safe LAB03 checks: one echo request, one normal GET, and labeled synthetic records.
set -Eeuo pipefail
export LC_ALL=C
readonly KALI=192.168.10.1 WAZUH=192.168.10.50 UBUNTU=192.168.10.60
readonly TEST_LOG=/var/ossec/logs/lab03-telegram-test.json
readonly RUN_PAUSE_SECONDS=12

time_utc() { date -u +%FT%T.%3NZ; }
has_address() { ip -o -4 address show | awk -v a="$1" '{split($4,b,"/")} b[1]==a{found=1} END{exit !found}'; }
usage() {
    echo 'Usage: bash lab-alert-tests.sh [menu|all|ping|http-root|http|native|duplicate|negative|limit|filter]'
}
require_probe_route() {
    local route
    has_address "$KALI" || { echo "Run network checks on Kali ($KALI)."; exit 2; }
    route=$(ip -4 route get "$UBUNTU" from "$KALI")
    [[ $route == *" dev vboxnet0 "* ]] || { echo 'Unexpected laboratory route'; exit 2; }
}
network_case() {
    local id=$1 status path=/wazuh-lab-test
    require_probe_route
    printf 'CASE %s START %s\n' "$id" "$(time_utc)"
    if [[ $id == S1 ]]; then
        ping -n -I "$KALI" -c 1 -W 2 "$UBUNTU"
    else
        [[ $id != S2 ]] || path=/
        status=$(curl --noproxy '*' --interface "$KALI" --connect-timeout 3 --max-time 6 \
            -sS -o /dev/null -w '%{http_code}' "http://$UBUNTU:8088$path")
        printf 'HTTP %s\n' "$status"
        [[ $status == 200 || ( $id == S2B && $status == 404 ) ]]
    fi
}
test_record() {
    local id=$1 run=$2
    [[ $run =~ ^[0-9]{8}T[0-9]{6}Z$ ]]
    has_address "$WAZUH"
    systemctl is-active --quiet wazuh-manager
    printf 'CASE %s START %s\n' "$id" "$(time_utc)"
    sudo -n /usr/bin/python3 - "$TEST_LOG" "$id" "$run" <<'PY'
import datetime
import json
import os
import stat
import sys

path, case, run = sys.argv[1:]
if case not in {"S3", "S4", "S5"}:
    raise SystemExit("unsupported case")
event = {
    "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "lab03_test": "LAB03_TELEGRAM_SAFE_TEST",
    "lab03_run": run,
    "lab03_case": case,
    "src_ip": "192.168.10.1",
    "dest_ip": "192.168.10.60",
    "src_port": {"S3": 39203, "S4": 39204, "S5": 39205}[case],
    "dest_port": 8088,
    "proto": "TCP",
    "event_type": "http" if case == "S5" else "alert",
}
if case != "S5":
    event["alert"] = {
        "signature": "LAB03 synthetic record",
        "signature_id": 1000001,
        "severity": 3,
        "category": "Potentially Bad Traffic",
    }

fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
with os.fdopen(fd, "a", encoding="utf-8") as output:
    metadata = os.fstat(output.fileno())
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o022:
        raise SystemExit("unexpected test log ownership or permissions")
    print(json.dumps(event), file=output)
print("synthetic_record_written", case, run, event["timestamp"])
PY
}
isolated_limit() {
    has_address "$WAZUH"
    printf 'CASE S6 START %s\n' "$(time_utc)"
    sudo -n -u wazuh /usr/bin/env PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 - <<'PY'
import tempfile
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

loader = SourceFileLoader("lab03_integration", "/var/ossec/integrations/custom-telegram")
spec = spec_from_loader(loader.name, loader)
integration = module_from_spec(spec)
loader.exec_module(integration)
limits = integration.read_json(integration.SETTINGS)["limits"]
cap = int(limits["messages_per_minute"])
event = dict(test=True, source="suricata", rule="86601", sid="1000001", agent_id="000",
             src_ip="192.168.10.1", dst_ip="192.168.10.60", dst_port=8088, protocol="TCP")
with tempfile.TemporaryDirectory() as scratch:
    db = Path(scratch) / "isolated.sqlite3"
    states = [integration.reserve(db, dict(event, dst_port=8088 + i), limits, 1000)
              for i in range(cap + 1)]
    duplicate = integration.reserve(db, event, limits, 1001)
    next_minute = integration.reserve(db, dict(event, dst_port=8088 + cap), limits, 1061)
print(f"isolated_limit reserved={states.count('reserved')} excess={states[-1]} "
      f"duplicate={duplicate} next_minute={next_minute} network_requests=0")
assert states == ["reserved"] * cap + ["rate_limited"]
assert duplicate == "duplicate" and next_minute == "reserved"
PY
}
integration_filter() {
    has_address "$WAZUH"
    printf 'CASE S7 START %s\n' "$(time_utc)"
    sudo -n -u wazuh /usr/bin/python3 - <<'PY'
import json
import subprocess
import tempfile
from pathlib import Path

alert = {"rule": {"id": "5715", "level": 3, "groups": ["syslog", "sshd", "authentication_success"]},
         "data": {"srcip": "192.168.10.1"}}
with tempfile.TemporaryDirectory() as scratch:
    path = Path(scratch) / "control.json"
    path.write_text(json.dumps(alert), encoding="utf-8")
    result = subprocess.run(["/var/ossec/integrations/custom-telegram", "--test", str(path)],
                            check=True, capture_output=True, text=True)
    print(result.stdout.strip())
    assert result.stdout.strip() == "status=filtered"
PY
}
manager_mode() {
    local action=$1 run=$2
    case "$action" in
        native) test_record S3 "$run" ;;
        duplicate) test_record S4 "$run" ;;
        negative) test_record S5 "$run" ;;
        limit) isolated_limit ;;
        filter) integration_filter ;;
        manager-all)
            test_record S3 "$run"; sleep "$RUN_PAUSE_SECONDS"
            test_record S4 "$run"; sleep "$RUN_PAUSE_SECONDS"
            test_record S5 "$run"; sleep "$RUN_PAUSE_SECONDS"
            isolated_limit; integration_filter ;;
        *) usage; return 2 ;;
    esac
}
run_manager() {
    local action=$1 run=$2
    if has_address "$WAZUH"; then
        manager_mode "$action" "$run"
    else
        has_address "$KALI"
        ssh -T -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o ConnectTimeout=8 \
            -p 2222 "${LAB03_WAZUH_SSH_USER:?set LAB03_WAZUH_SSH_USER}@127.0.0.1" "bash -s -- $action $run" < "${BASH_SOURCE[0]}"
    fi
}

mode=${1:-menu}
case "$mode" in
    --help|-h) usage; exit 0 ;;
    menu)
        printf '%s\n' '1 ICMP echo' '2 HTTP GET /wazuh-lab-test' 'r HTTP GET /' '3 Синтетический алерт' \
            '4 Повтор синтетического алерта' '5 Негативный контроль HTTP' \
            '6 Лимит в изолированной БД' '7 Фильтр Telegram' 'a Последовательно все'
        read -r -p 'Выбор: ' choice
        case "$choice" in
            1) mode=ping ;; 2) mode=http ;; r|R) mode=http-root ;; 3) mode=native ;; 4) mode=duplicate ;;
            5) mode=negative ;; 6) mode=limit ;; 7) mode=filter ;; a|A) mode=all ;;
            *) usage; exit 2 ;;
        esac ;;
esac
run=${2:-$(date -u +%Y%m%dT%H%M%SZ)}
[[ $run =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || { usage; exit 2; }
printf 'RUN %s MODE %s START %s\n' "$run" "$mode" "$(time_utc)"
case "$mode" in
    ping) network_case S1 ;;
    http-root) network_case S2 ;;
    http) network_case S2B ;;
    native|duplicate|negative|limit|filter|manager-all) run_manager "$mode" "$run" ;;
    all)
        network_case S1; sleep "$RUN_PAUSE_SECONDS"
        network_case S2; sleep "$RUN_PAUSE_SECONDS"
        network_case S2B; sleep "$RUN_PAUSE_SECONDS"
        run_manager manager-all "$run" ;;
    *) usage; exit 2 ;;
esac
printf 'RUN %s END %s\n' "$run" "$(time_utc)"

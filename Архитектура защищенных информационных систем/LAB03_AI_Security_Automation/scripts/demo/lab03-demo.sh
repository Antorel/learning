#!/usr/bin/env bash
# LAB03 classroom demo. Fixed destinations and one control of each type in the compact run.
set -Eeuo pipefail
export LC_ALL=C
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
readonly KALI_IP=192.168.10.1 UBUNTU_IP=192.168.10.60
readonly -a SSH_OPTIONS=(-o ConnectTimeout=6 -o StrictHostKeyChecking=yes -o UpdateHostKeys=no)
manager() { ssh -T "${SSH_OPTIONS[@]}" -p 2222 "${LAB03_WAZUH_SSH_USER:?set LAB03_WAZUH_SSH_USER}@127.0.0.1" "$@"; }
ubuntu() { ssh -tt "${SSH_OPTIONS[@]}" -p 2223 "${LAB03_UBUNTU_SSH_USER:?set LAB03_UBUNTU_SSH_USER}@127.0.0.1" "$@"; }

verify_kali() {
    local route
    route=$(ip -4 route get "$UBUNTU_IP" from "$KALI_IP")
    [[ $route == *" dev vboxnet0 "* ]] || { echo 'Нужен Kali с маршрутом через vboxnet0.' >&2; return 2; }
}

health() {
    verify_kali
    printf '\n--- Kali ---\n'
    date -u +%FT%TZ
    systemctl is-active ssh
    VBoxManage list runningvms | awk '/"Wazuh v4.14.10 OVA"|"ubuntu_server"/'
    free -m
    uptime
    printf '\n--- Wazuh ---\n'
    manager 'systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat &&
      sudo -n /var/ossec/bin/agent_control -l | grep "001" &&
      sudo -n /var/ossec/bin/wazuh-control status | grep "integratord"'
    printf '\n--- Ubuntu ---\n'
    ubuntu 'systemctl is-active wazuh-agent suricata wazuh-attack-lab-http lab03-waf lab03-waf-normalizer &&
      sudo grep "^SecRuleEngine " /etc/apache2/lab03-waf/modsecurity-lab.conf &&
      sudo suricatasc -c ruleset-stats'
}

compact() {
    verify_kali
    local run
    run="$(date -u +%Y%m%dT%H%M%SZ)"
    printf '\nLAB03 DEMO %s · %s\n' "$run" "$(date -u +%FT%T.%3NZ)"
    bash "$here/waf-lab-tests.sh" On 1
    bash "$here/waf-lab-tests.sh" On 2
    printf 'LAB03 DEMO %s · один лабораторный ICMP · %s\n' "$run" "$(date -u +%FT%T.%3NZ)"
    bash "$here/lab-alert-tests.sh" ping
    printf 'LAB03 DEMO %s · синтетическая запись Manager\n' "$run"
    manager "sudo -n /usr/bin/python3 - '$run'" <<'PY'
import datetime
import json
import os
import re
import stat
import sys
run = sys.argv[1]
if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", run):
    raise SystemExit("invalid lab run ID")
path = "/var/ossec/logs/lab03-telegram-test.json"
event = {
    "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "event_type": "alert", "lab03_test": "LAB03_TELEGRAM_SAFE_TEST", "lab03_demo": run,
    "src_ip": "192.168.10.1", "dest_ip": "192.168.10.60",
    "src_port": 39804, "dest_port": 8088, "proto": "TCP",
    "alert": {"signature": "LAB03 DEMO synthetic record", "signature_id": 1000001,
              "severity": 3, "category": "Potentially Bad Traffic"},
}
with os.fdopen(os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW), "a") as h:
    metadata = os.fstat(h.fileno())
    if metadata.st_uid != 0 or not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o022:
        raise SystemExit("unexpected test log metadata")
    print(json.dumps(event), file=h)
print("synthetic", run, event["timestamp"])
PY
    sleep 3
    local blocked
    blocked=$(bash "$here/waf-lab-tests.sh" On 8)
    printf '%s\n' "$blocked"
    awk '$1=="CASE" && $2=="S7" && $7==403 {ok=1} END{exit !ok}' <<< "$blocked"
    printf 'LAB03 DEMO %s · конец %s\n' "$run" "$(date -u +%FT%T.%3NZ)"
}

case "${1:-menu}" in
    --health) health; exit ;;
    --compact) compact; exit ;;
    --help) printf '%s\n' 'bash lab03-demo.sh [--health|--compact]'; exit ;;
    menu) ;;
    *) exit 2 ;;
esac
verify_kali
while true; do
    printf '\n%s\n' 'LAB03 · Демонстрация на Kali' \
        '1  Состояние стенда' \
        '2  Параметры Kali' \
        '3  Меню событий Suricata и Wazuh' \
        '4  Меню испытаний WAF' \
        '5  Обычный запрос через WAF' \
        '6  Блокировка контрольного запроса WAF' \
        '7  Компактная демонстрация' \
        '0  Выход'
    read -r -p 'Выбор: ' choice || exit 0
    rc=0
    case "$choice" in
        1) (health) || rc=$? ;;
        2) bash "$here/system-audit.sh" || rc=$? ;;
        3) bash "$here/lab-alert-tests.sh" || rc=$? ;;
        4) bash "$here/waf-lab-tests.sh" || rc=$? ;;
        5) bash "$here/waf-lab-tests.sh" On 2 || rc=$? ;;
        6) bash "$here/waf-lab-tests.sh" On 8 || rc=$? ;;
        7) ("$BASH" "$0" --compact) || rc=$? ;;
        0) exit 0 ;;
        *) echo 'Выбери пункт 0–7.' ;;
    esac
    if ((rc)); then printf 'Команда завершилась с кодом %s. См. вывод выше.\n' "$rc"; fi
done

#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $EUID == 0 ]] || { echo "run as root; credentials must arrive on stdin"; exit 2; }
base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
w=/var/ossec
conf=$w/etc/ossec.conf
cfg=$w/etc/custom-telegram
state=$w/queue/custom-telegram
program=$w/integrations/custom-telegram
testlog=$w/logs/lab03-telegram-test.json
exec 9>/run/lock/lab03-telegram.lock
flock -n 9
if [[ -d $cfg && -r $cfg/backup-path && -f $program && -d $state && -f $testlog ]] &&
   [[ $(grep -c '<name>custom-telegram</name>' "$conf") == 1 ]] &&
   grep -qF 'LAB03 custom-telegram begin' "$conf"; then
    echo 'already_installed'
    exit 0
fi
for target in "$cfg" "$state" "$program" "$testlog"; do
    [[ ! -e $target && ! -L $target ]] || { echo 'existing_path_conflict'; exit 2; }
done
if grep -Eq 'custom-telegram|lab03-telegram-test\.json' "$conf"; then
    echo 'existing_config_conflict'
    exit 2
fi

backup=$(mktemp -d /var/lib/wazuh-telegram.XXXXXXXX)
cp -a -- "$conf" "$backup/ossec.conf"
candidate=$(mktemp "$w/etc/.ossec-lab03.XXXXXXXX")
started=0
committed=0
finish() {
    local rc=$?
    trap - EXIT
    if (( ! committed )); then
        local restore_ok=1
        if (( started )); then
            cp -a -- "$backup/ossec.conf" "$candidate" &&
                mv -fT -- "$candidate" "$conf" &&
                systemctl restart wazuh-manager || restore_ok=0
        fi
        if (( restore_ok )); then
            rm -f -- "$program" "$testlog" "$cfg/telegram.json" "$cfg/secrets.json" "$cfg/backup-path" "$cfg/rollback.sh"
            rm -f -- "$state/delivery.sqlite3" "$state/delivery.sqlite3-journal" "$state/delivery.sqlite3-wal" "$state/delivery.sqlite3-shm"
            rmdir -- "$cfg" "$state" 2>/dev/null || true
        else
            echo "automatic_recovery_failed backup=$backup" >&2
        fi
    fi
    rm -f -- "$candidate"
    exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

install -d -o root -g wazuh -m 0750 "$cfg"
install -d -o wazuh -g wazuh -m 0700 "$state"
install -o root -g wazuh -m 0750 -- "$base/scripts/telegram/custom-telegram.py" "$program"
install -o root -g wazuh -m 0750 -- "$base/scripts/telegram/rollback-telegram.sh" "$cfg/rollback.sh"
install -o root -g wazuh -m 0640 -- "$base/configs/telegram.example.json" "$cfg/telegram.json"
install -o root -g wazuh -m 0640 /dev/null "$testlog"
install -o root -g wazuh -m 0640 /dev/null "$cfg/secrets.json"
printf 'credentials_input_ready\n'
python3 -c '
import json,re,sys
try:
    obj=json.loads(sys.stdin.readline(8193))
    if set(obj)!={"token","chat_id"} or not re.fullmatch(r"[0-9]{5,16}:[A-Za-z0-9_-]{25,100}",obj["token"]) or not re.fullmatch(r"-?[0-9]{5,20}",str(obj["chat_id"])):
        raise ValueError()
    with open(sys.argv[1],"w") as f:
        json.dump(obj,f)
        f.write("\n")
except (OSError,ValueError,TypeError,KeyError):
    sys.exit("invalid_credentials_input")
' "$cfg/secrets.json"
printf '%s\n' "$backup" > "$cfg/backup-path"
cp -a -- "$conf" "$candidate"
python3 - "$candidate" "$base/configs/wazuh-telegram-integration.xml" <<'PY'
import pathlib,re,sys,xml.etree.ElementTree as ET
destination, template = map(pathlib.Path,sys.argv[1:])
original = destination.read_bytes()
block = template.read_bytes().strip(b"\r\n")
matches = list(re.finditer(rb"(?m)^[ \t]*</ossec_config>", original))
if not matches:
    raise SystemExit("no ossec_config closing tag")
position = matches[0].start()
updated = original[:position] + block + b"\n" + original[position:]
wrapped = re.sub(rb"^\s*<\?xml[^?]*\?>", b"", updated, count=1)
root = ET.fromstring(b"<configurations>" + wrapped + b"</configurations>")
if sum(n.findtext("name") == "custom-telegram" for n in root.findall("ossec_config/integration")) != 1:
    raise SystemExit("integration block count mismatch")
destination.write_bytes(updated)
PY
started=1
mv -fT -- "$candidate" "$conf"
"$w/bin/wazuh-analysisd" -t
"$w/bin/wazuh-logcollector" -t
"$w/bin/wazuh-integratord" -t
systemctl restart wazuh-manager
systemctl is-active --quiet wazuh-manager
daemon_status=$("$w/bin/wazuh-control" status || true)
grep -q '^wazuh-integratord is running' <<< "$daemon_status"
committed=1
printf 'deployed backup=%s\n' "$backup"

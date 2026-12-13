#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $EUID == 0 ]] || { echo 'run as root'; exit 2; }
[[ $# == 0 || ( $# == 1 && $1 == --check ) ]] || exit 2
w=/var/ossec
conf=$w/etc/ossec.conf
cfg=$w/etc/custom-telegram
state=$w/queue/custom-telegram
program=$w/integrations/custom-telegram
testlog=$w/logs/lab03-telegram-test.json
exec 9>/run/lock/lab03-telegram.lock
flock -n 9
if [[ ! -e $cfg/backup-path ]]; then
    if grep -q 'LAB03 custom-telegram begin' "$conf"; then echo 'owned_block_without_metadata'; exit 2; fi
    echo 'not_installed'
    exit 0
fi
read -r original < "$cfg/backup-path"
[[ $original =~ ^/var/lib/wazuh-telegram\.[A-Za-z0-9]+$ && -f $original/ossec.conf ]]
candidate=$(mktemp "$w/etc/.ossec-unlab03.XXXXXXXX")
trap 'rm -f -- "$candidate"' EXIT
cp -a -- "$conf" "$candidate"
python3 - "$candidate" <<'PY'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1])
old=p.read_bytes()
new,n=re.subn(rb"(?ms)^<!-- LAB03 custom-telegram begin -->\n.*?^<!-- LAB03 custom-telegram end -->\n",b"",old)
if n!=1 or b"<name>custom-telegram</name>" in new:
    raise SystemExit("managed block missing or ambiguous")
p.write_bytes(new)
PY
if [[ ${1:-} == --check ]]; then printf 'rollback_ready original=%s\n' "$original"; exit 0; fi
snapshot=$(mktemp -d /var/lib/wazuh-telegram-rollback.XXXXXXXX)
cp -a -- "$conf" "$snapshot/ossec.conf"
mv -fT -- "$candidate" "$conf"
if ! { "$w/bin/wazuh-analysisd" -t &&
       "$w/bin/wazuh-logcollector" -t &&
       systemctl restart wazuh-manager &&
       systemctl is-active --quiet wazuh-manager; }; then
    cp -a -- "$snapshot/ossec.conf" "$candidate"
    mv -fT -- "$candidate" "$conf"
    systemctl restart wazuh-manager
    echo 'rollback_reverted'
    exit 1
fi
rm -f -- "$program" "$testlog" "$cfg/telegram.json" "$cfg/secrets.json" "$cfg/backup-path" "$cfg/rollback.sh"
rm -f -- "$state/delivery.sqlite3" "$state/delivery.sqlite3-journal" "$state/delivery.sqlite3-wal" "$state/delivery.sqlite3-shm"
rmdir -- "$cfg" "$state"
printf 'rolled_back backup=%s\n' "$snapshot"

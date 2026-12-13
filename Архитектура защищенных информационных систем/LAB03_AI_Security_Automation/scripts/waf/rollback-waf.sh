#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $EUID -eq 0 ]] || { echo 'run_as_root'; exit 2; }
[[ $# -eq 0 || ( $# -eq 1 && $1 == --check ) ]] || exit 2

readonly CONFIG=/etc/apache2/lab03-waf
readonly LOGS=/var/log/lab03-waf
readonly UNIT=/etc/systemd/system/lab03-waf.service
readonly ROTATE=/etc/logrotate.d/lab03-waf
readonly SERVICE=lab03-waf.service
readonly PRIVATE_RUNTIME=/opt/lab03-waf-runtime
exec 9>/run/lock/lab03-waf.lock
flock -n 9
if [[ ! -f $CONFIG/backup-path ]]; then
    [[ ! -e $UNIT && ! -e $ROTATE && ! -e $CONFIG && ! -e $LOGS ]] || { echo 'managed_metadata_missing'; exit 2; }
    echo 'not_installed'
    exit 0
fi

read -r original < "$CONFIG/backup-path"
read -r mode < "$CONFIG/mode"
[[ $mode == apt || $mode == isolated ]]
[[ $original =~ ^/var/lib/lab03-waf[.][A-Za-z0-9]+$ && -d $original && -f $original/before.txt ]]
[[ -f $UNIT && -d $LOGS && -f $ROTATE ]]
[[ $(stat -c %u "$CONFIG/backup-path") == 0 ]]
if [[ $mode == isolated ]]; then [[ -d $PRIVATE_RUNTIME && ! -L $PRIVATE_RUNTIME ]]; fi
if [[ ${1:-} == --check ]]; then
    printf 'rollback_ready baseline=%s\n' "$original"
    exit 0
fi

snapshot=$(mktemp -d /var/lib/lab03-waf-rollback.XXXXXXXX)
cp -a -- "$CONFIG" "$snapshot/config"
cp -a -- "$UNIT" "$snapshot/unit.service"
cp -a -- "$ROTATE" "$snapshot/logrotate.conf"
systemctl disable --now "$SERVICE"
[[ -z $(ss -H -ltn 'sport = :8080' | awk '$4=="192.168.10.60:8080"') ]]
mv -T -- "$LOGS" "$snapshot/logs"
if [[ $mode == isolated ]]; then mv -T -- "$PRIVATE_RUNTIME" "$snapshot/private-runtime"; fi
rm -f -- "$UNIT" "$ROTATE" "$CONFIG/apache2.conf" "$CONFIG/vhost.conf" "$CONFIG/modsecurity-lab.conf" \
    "$CONFIG/crs-loader.conf" "$CONFIG/backup-path" "$CONFIG/rollback.sh" \
    "$CONFIG/modsecurity-base.conf" "$CONFIG/mode" "$CONFIG/runtime.conf" "$CONFIG/runtime.env"
rmdir -- "$CONFIG"
if [[ $mode == isolated ]] && grep -Fxq 'absent /etc/apache2' "$original/before.txt"; then
    rmdir -- /etc/apache2 2>/dev/null || true
fi
systemctl daemon-reload
systemctl is-active --quiet wazuh-attack-lab-http.service
curl --noproxy '*' -fsS --max-time 8 -o /dev/null http://192.168.10.60:8088/
printf 'waf_rolled_back snapshot=%s packages_retained=yes\n' "$snapshot"

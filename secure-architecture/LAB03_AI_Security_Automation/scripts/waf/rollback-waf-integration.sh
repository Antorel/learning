#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $EUID -eq 0 && ( $# -eq 0 || ( $# -eq 1 && $1 == --check ) ) ]] || exit 2
state=/var/lib/lab03-waf-integration
events=/var/lib/lab03-waf-events
unit=/etc/systemd/system/lab03-waf-normalizer.service
normalizer=/usr/local/lib/lab03-waf-normalize.py
rotation=/etc/logrotate.d/lab03-waf-events
waf_dir=/etc/apache2/lab03-waf
exec 9>/run/lock/lab03-waf-integration.lock
flock -n 9
[[ -f $state/role && -f $state/ossec.conf ]] || { echo not_installed; exit 0; }
role=$(<"$state/role")
case "$role" in ubuntu|manager) ;; *) exit 2 ;; esac
if [[ ${1:-} == --check ]]; then printf 'rollback_ready role=%s\n' "$role"; exit 0; fi
# Restore the installation baseline. Keep the snapshot and event evidence.
cp -a -- "$state/ossec.conf" /var/ossec/etc/ossec.conf
if [[ $role == ubuntu ]]; then
    if [[ -e $unit ]]; then systemctl disable --now lab03-waf-normalizer.service; fi
    for file in apache2.conf vhost.conf modsecurity-lab.conf; do
        cp -a -- "$state/$file" "$waf_dir/$file"
    done
    rm -f -- "$unit" "$normalizer" "$rotation"
    if [[ -d $events ]]; then mv -T -- "$events" "$state/events-diverted"; fi
    systemctl daemon-reload
    (
        set -a
        . "$waf_dir/runtime.env"
        "$LAB03_APACHE_BIN" -t -f "$waf_dir/apache2.conf"
    )
    /var/ossec/bin/wazuh-logcollector -t
    systemctl reload lab03-waf.service
    systemctl restart wazuh-agent.service
    systemctl is-active --quiet lab03-waf.service
    systemctl is-active --quiet wazuh-agent.service
else
    cp -a -- "$state/custom-telegram" /var/ossec/integrations/custom-telegram
    cp -a -- "$state/telegram.json" /var/ossec/etc/custom-telegram/telegram.json
    rm -f -- /var/ossec/etc/rules/lab03_waf_rules.xml
    /var/ossec/bin/wazuh-analysisd -t
    /var/ossec/bin/wazuh-integratord -t
    systemctl restart wazuh-manager.service
    systemctl is-active --quiet wazuh-manager.service
fi
archive=$(mktemp -d /var/lib/lab03-waf-integration-rollback.XXXXXXXX)
mv -T -- "$state" "$archive/baseline"
printf 'integration_rolled_back role=%s archive=%s\n' "$role" "$archive"

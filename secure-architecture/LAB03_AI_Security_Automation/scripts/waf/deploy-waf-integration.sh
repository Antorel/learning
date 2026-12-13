#!/usr/bin/env bash
set -Eeuo pipefail
export LC_ALL=C
umask 077
[[ $EUID -eq 0 ]] || { echo run_as_root; exit 2; }
base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
state=/var/lib/lab03-waf-integration
events=/var/lib/lab03-waf-events
unit=/etc/systemd/system/lab03-waf-normalizer.service
normalizer=/usr/local/lib/lab03-waf-normalize.py
rotation=/etc/logrotate.d/lab03-waf-events
agent_conf=/var/ossec/etc/ossec.conf
waf_dir=/etc/apache2/lab03-waf
rule_file=/var/ossec/etc/rules/lab03_waf_rules.xml
program=/var/ossec/integrations/custom-telegram
settings=/var/ossec/etc/custom-telegram/telegram.json
exec 9>/run/lock/lab03-waf-integration.lock
flock -n 9

has_ip() { ip -o -4 address show | awk -v ip="$1" '{split($4,a,"/")} a[1]==ip{found=1} END{exit !found}'; }
syntax_waf() {
    (
        set -a
        . "$waf_dir/runtime.env"
        "$LAB03_APACHE_BIN" -t -f "$waf_dir/apache2.conf"
    )
}
health_http() {
    curl --noproxy '*' -fsS --connect-timeout 2 --max-time 5 -o /dev/null \
        -H 'Host: lab03-waf.local' http://192.168.10.60:8080/
}
role=${1:-}
if [[ $role == mode ]]; then
    has_ip 192.168.10.60
    [[ $# -eq 2 && ( $2 == On || $2 == DetectionOnly ) && -f $state/modsecurity-lab.conf ]]
    requested=$2
    prior=$(mktemp "$state/mode-before.XXXXXXXX")
    cp -a -- "$waf_dir/modsecurity-lab.conf" "$prior"
    candidate=$(mktemp "$waf_dir/.mode.XXXXXXXX")
    cp -a -- "$prior" "$candidate"
    python3 - "$candidate" "$requested" <<'PY'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1])
text,count=re.subn(r"(?m)^SecRuleEngine (?:On|DetectionOnly)[ \t]*$","SecRuleEngine "+sys.argv[2],p.read_text())
if count!=1: raise SystemExit("waf_mode_directive_conflict")
p.write_text(text)
PY
    mv -fT -- "$candidate" "$waf_dir/modsecurity-lab.conf"
    if ! { syntax_waf && systemctl reload lab03-waf.service && sleep 1 &&
        systemctl is-active --quiet lab03-waf.service && health_http; }; then
        cp -a -- "$prior" "$waf_dir/modsecurity-lab.conf"
        syntax_waf && systemctl reload lab03-waf.service
        echo mode_change_reverted
        exit 1
    fi
    printf 'waf_mode=%s previous_snapshot=%s\n' "$requested" "$prior"
    exit 0
fi
[[ $# -eq 1 ]]
case "$role" in
    ubuntu) has_ip 192.168.10.60; systemctl is-active --quiet lab03-waf.service; systemctl is-active --quiet wazuh-agent ;;
    manager) has_ip 192.168.10.50; systemctl is-active --quiet wazuh-manager ;;
    *) echo 'usage: deploy-waf-integration.sh ubuntu|manager|mode On'; exit 2 ;;
esac
if [[ -f $state/complete ]]; then
    [[ $(<"$state/role") == "$role" ]]
    echo already_installed
    exit 0
fi
[[ ! -e $state && ! -L $state ]]
if [[ $role == ubuntu ]]; then
    for path in "$events" "$unit" "$normalizer" "$rotation"; do [[ ! -e $path && ! -L $path ]]; done
    ! grep -Fq "$events/events.json" "$agent_conf"
else
    [[ ! -e $rule_file && ! -L $rule_file ]]
    if grep -rEq '<rule[[:space:]][^>]*id="100(109|110|111|112|113)"' /var/ossec/etc/rules /var/ossec/ruleset/rules; then
        echo wazuh_rule_id_conflict
        exit 2
    fi
    [[ -x $program && -r $settings ]]
fi
mkdir -m 0700 "$state"
printf '%s\n' "$role" > "$state/role"
cp -a -- "$agent_conf" "$state/ossec.conf"
install -m 0700 "$base/scripts/waf/rollback-waf-integration.sh" "$state/rollback.sh"
if [[ $role == ubuntu ]]; then
    cp -a -- "$waf_dir/apache2.conf" "$waf_dir/vhost.conf" "$waf_dir/modsecurity-lab.conf" "$state/"
else
    cp -a -- "$program" "$state/custom-telegram"
    cp -a -- "$settings" "$state/telegram.json"
fi
finished=0
 # Rollback takes its own lock for normal use. Release this lock only within the error path.
finish() {
    local rc=$?
    trap - EXIT
    if (( ! finished )); then
        echo deployment_failed_attempting_rollback >&2
        flock -u 9
        "$state/rollback.sh" || echo automatic_rollback_requires_attention >&2
    fi
    exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ $role == ubuntu ]]; then
    install -d -o root -g wazuh -m 0750 "$events"
    install -o root -g wazuh -m 0640 /dev/null "$events/events.json"
    date +%s > "$events/start-epoch"
    install -o root -g root -m 0755 "$base/scripts/waf/normalize-waf.py" "$normalizer"
    install -o root -g root -m 0644 "$base/configs/lab03-waf-normalizer.service" "$unit"
    install -o root -g root -m 0644 "$base/configs/waf-events-logrotate.conf" "$rotation"
    python3 - "$agent_conf" "$base/configs/waf-agent-localfile.xml" "$waf_dir" <<'PY'
import pathlib,re,sys,xml.etree.ElementTree as ET
p,fragment,waf=map(pathlib.Path,sys.argv[1:])
text=p.read_text()
text,n=re.subn(r"(?m)^[ \t]*</ossec_config>",lambda m:fragment.read_text().strip()+"\n"+m.group(),text,count=1)
if n!=1: raise SystemExit("agent_config_root_not_found")
ET.fromstring("<roots>"+text+"</roots>")
p.write_text(text)
main=waf/"apache2.conf"
original=main.read_text()
if "LoadModule headers_module" in original: raise SystemExit("unexpected headers module")
main.write_text(original.replace('LoadModule unique_id_module', 'LoadModule headers_module "${LAB03_MODULES}/mod_headers.so"\nLoadModule unique_id_module',1))
vhost=waf/"vhost.conf"
original=vhost.read_text()
if original.count("%{UNIQUE_ID}e\"")!=1: raise SystemExit("unexpected access format")
vhost.write_text(original.replace("%{UNIQUE_ID}e\"", "%{UNIQUE_ID}e %U\"\n    Header always set X-Lab03-Transaction \"%{UNIQUE_ID}e\"",1))
PY
    /var/ossec/bin/wazuh-logcollector -t
    syntax_waf
    logrotate -d "$rotation" > "$state/logrotate-check.txt" 2>&1
    systemctl daemon-reload
    systemctl reload lab03-waf.service
    systemctl restart wazuh-agent.service
    systemctl enable --now lab03-waf-normalizer.service
    systemctl is-active --quiet lab03-waf-normalizer.service
    systemctl is-active --quiet wazuh-agent.service
    health_http
else
    PYTHONDONTWRITEBYTECODE=1 python3 "$base/tests/test-telegram-integration.py"
    install -o root -g wazuh -m 0640 "$base/configs/waf-wazuh-rules.xml" "$rule_file"
    python3 - "$agent_conf" "$settings" "$base/configs/telegram.example.json" <<'PY'
import json,pathlib,re,sys,xml.etree.ElementTree as ET
conf,settings,example=map(pathlib.Path,sys.argv[1:])
scope=json.loads(example.read_text())["waf"]
current=json.loads(settings.read_text())
if "waf" in current: raise SystemExit("existing_waf_filter")
current["waf"]=scope
text=conf.read_text()
marker=re.compile(r"(?s)(<!-- LAB03 custom-telegram begin -->.*?<rule_id>)([^<]+)(</rule_id>.*?<!-- LAB03 custom-telegram end -->)")
def extend(m):
    ids=m.group(2).strip().split(",")
    if set(ids)&set(scope["rule_ids"]):raise SystemExit("existing_waf_integrator_ids")
    return m.group(1)+",".join(ids+scope["rule_ids"])+m.group(3)
text,n=marker.subn(extend,text)
if n!=1: raise SystemExit("existing_integrator_section_not_unique")
ET.fromstring("<roots>"+text+"</roots>")
settings.write_text(json.dumps(current,indent=2)+"\n")
conf.write_text(text)
PY
    install -o root -g wazuh -m 0750 "$base/scripts/telegram/custom-telegram.py" "$program"
    /var/ossec/bin/wazuh-analysisd -t
    /var/ossec/bin/wazuh-integratord -t
    systemctl restart wazuh-manager.service
    systemctl is-active --quiet wazuh-manager.service
    daemon_status=$(/var/ossec/bin/wazuh-control status || true)
    grep -q '^wazuh-integratord is running' <<< "$daemon_status"
fi
touch "$state/complete"
finished=1
printf 'waf_integration_deployed role=%s backup=%s\n' "$role" "$state"

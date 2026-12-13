#!/usr/bin/env bash
set -Eeuo pipefail
export LC_ALL=C
umask 027

readonly HOST_IP=192.168.10.60
readonly BACKEND=http://192.168.10.60:8088/
readonly FRONTEND=http://192.168.10.60:8080/
readonly CONFIG=/etc/apache2/lab03-waf
readonly LOGS=/var/log/lab03-waf
readonly UNIT=/etc/systemd/system/lab03-waf.service
readonly ROTATE=/etc/logrotate.d/lab03-waf
readonly SERVICE=lab03-waf.service
readonly PRIVATE_RUNTIME=/opt/lab03-waf-runtime
readonly -a PACKAGES=(apache2 libapache2-mod-security2 modsecurity-crs logrotate)
PROJECT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
mode=apt
deb_dir=
if [[ $# -eq 2 && $1 == --isolated ]]; then
    mode=isolated
    deb_dir=$(realpath -e -- "$2")
    [[ -d $deb_dir ]]
elif [[ $# -ne 0 ]]; then
    echo 'usage: deploy-waf.sh [--isolated VERIFIED_DEB_DIRECTORY]'
    exit 2
fi

[[ $EUID -eq 0 ]] || { echo 'run_as_root'; exit 2; }
exec 9>/run/lock/lab03-waf.lock
flock -n 9

package_installed() {
    [[ $(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null) == installed ]]
}

http_get() {
    curl --noproxy '*' -fsS --connect-timeout 2 --max-time 8 "$@"
}

select_runtime() {
    if [[ $mode == isolated ]]; then prefix=$PRIVATE_RUNTIME; else prefix=; fi
    apache_bin=$prefix/usr/sbin/apache2
    apache_root=$prefix/etc/apache2
    modules_dir=$prefix/usr/lib/apache2/modules
    modsec_dir=$prefix/etc/modsecurity
    crs_dir=$prefix/usr/share/modsecurity-crs
    modsec_data=$prefix/var/cache/modsecurity
    if [[ $mode == isolated ]]; then library_path=$prefix/usr/lib/x86_64-linux-gnu; else library_path=; fi
}

apache_cli() {
    if [[ -n $library_path ]]; then
        env LD_LIBRARY_PATH="$library_path" "$apache_bin" "$@"
    else
        env -u LD_LIBRARY_PATH "$apache_bin" "$@"
    fi
}

validate_runtime() {
    apache_cli -t -f "$CONFIG/apache2.conf"
    local modules
    modules=$(apache_cli -M -f "$CONFIG/apache2.conf")
    grep -q 'security2_module' <<< "$modules"
    grep -q 'proxy_http_module' <<< "$modules"
    systemctl is-active --quiet "$SERVICE"
    local listeners
    listeners=$(ss -H -ltn 'sport = :8080' | awk '{print $4}')
    [[ $listeners == "$HOST_IP:8080" ]]
}

. /etc/os-release
[[ ${ID:-} == ubuntu ]] || { echo 'ubuntu_required'; exit 2; }
ip -o -4 address show | awk -v target="$HOST_IP" '{split($4,a,"/")} a[1]==target {ok=1} END{exit !ok}'
for file in waf-apache-main.conf waf-apache-vhost.conf modsecurity-lab.conf lab03-waf.service waf-logrotate.conf; do
    [[ -r $PROJECT/configs/$file ]]
done
[[ -r $PROJECT/scripts/waf/rollback-waf.sh ]]
systemctl is-active --quiet wazuh-attack-lab-http.service
if [[ -e $CONFIG/backup-path ]]; then
    read -r mode < "$CONFIG/mode"
    [[ $mode == apt || $mode == isolated ]]
    select_runtime
    cmp -s "$CONFIG/apache2.conf" "$PROJECT/configs/waf-apache-main.conf"
    cmp -s "$CONFIG/vhost.conf" "$PROJECT/configs/waf-apache-vhost.conf"
    cmp -s "$CONFIG/modsecurity-lab.conf" "$PROJECT/configs/modsecurity-lab.conf"
    cmp -s "$UNIT" "$PROJECT/configs/lab03-waf.service"
    cmp -s "$ROTATE" "$PROJECT/configs/waf-logrotate.conf"
    validate_runtime
    direct_hash=$(http_get "$BACKEND" | sha256sum)
    proxy_hash=$(http_get "$FRONTEND" | sha256sum)
    [[ $direct_hash == "$proxy_hash" ]]
    echo 'already_installed_and_healthy'
    exit 0
fi

for path in "$CONFIG" "$LOGS" "$UNIT" "$ROTATE"; do
    [[ ! -e $path && ! -L $path ]] || { echo "existing_path_conflict $path"; exit 2; }
done
[[ -z $(ss -H -ltn 'sport = :8080') ]] || { echo 'port_8080_in_use'; exit 2; }
if [[ $mode == isolated ]]; then
    [[ $(dpkg --print-architecture) == amd64 && ! -e $PRIVATE_RUNTIME && ! -L $PRIVATE_RUNTIME ]]
    package_installed logrotate || { echo 'isolated_mode_requires_existing_logrotate'; exit 2; }
    for package in apache2 libapache2-mod-security2 modsecurity-crs; do
        if package_installed "$package"; then echo 'isolated_mode_requires_uninstalled_waf_packages'; exit 2; fi
    done
fi
select_runtime

need_packages=0
for package in "${PACKAGES[@]}"; do
    if ! package_installed "$package"; then
        need_packages=1
        candidate=$(apt-cache policy "$package" | awk '/Candidate:/ {print $2}')
        [[ -n $candidate && $candidate != '(none)' ]] || { echo "missing_package_candidate $package"; exit 2; }
        printf 'candidate %s %s\n' "$package" "$candidate"
    fi
done
apache_new=0
if [[ $mode == apt ]] && ! package_installed apache2; then
    apache_new=1
    for path in /run/systemd/system/apache2.service /etc/systemd/system/apache2.service; do
        [[ ! -e $path && ! -L $path ]] || { echo 'existing_apache_unit_override'; exit 2; }
    done
elif [[ $mode == apt ]] && (( need_packages )) && systemctl is-active --quiet apache2.service; then
    echo 'stop_here_existing_active_apache_and_missing_packages'
    exit 2
fi

backup=$(mktemp -d /var/lib/lab03-waf.XXXXXXXX)
printf 'backup=%s\n' "$backup"
date -u +%FT%TZ > "$backup/before.txt"
for path in /etc/apache2 /etc/modsecurity; do
    if [[ -e $path ]]; then cp -a -- "$path" "$backup/"; else printf 'absent %s\n' "$path" >> "$backup/before.txt"; fi
done
(systemctl is-enabled apache2.service || true) >> "$backup/before.txt" 2>&1
for package in "${PACKAGES[@]}"; do
    dpkg-query -W -f='${Package} ${Version} ${db:Status-Status}\n' "$package" 2>/dev/null >> "$backup/before.txt" || true
done
http_get -o "$backup/backend-before.body" "$BACKEND"
sha256sum "$backup/backend-before.body"

masked=0
config_created=0
logs_created=0
unit_created=0
rotate_created=0
runtime_created=0
committed=0
restore_default_unit() {
    if (( masked )); then
        systemctl unmask --runtime apache2.service || return
        systemctl daemon-reload || return
        if package_installed apache2; then
            systemctl disable --now apache2.service || return
        fi
        masked=0
    fi
}
cleanup() {
    local rc=$?
    trap - EXIT
    if (( ! committed )); then
        restore_default_unit || echo 'default_unit_cleanup_failed' >&2
        if (( unit_created )); then
            if ! systemctl disable --now "$SERVICE"; then
                echo "managed_service_cleanup_failed backup=$backup" >&2
                exit 1
            fi
            rm -f -- "$UNIT"
            systemctl daemon-reload || true
        fi
        if (( rotate_created )); then rm -f -- "$ROTATE"; fi
        if (( config_created )); then
            rm -f -- "$CONFIG/apache2.conf" "$CONFIG/vhost.conf" "$CONFIG/modsecurity-lab.conf" \
                "$CONFIG/crs-loader.conf" "$CONFIG/backup-path" "$CONFIG/rollback.sh" \
                "$CONFIG/modsecurity-base.conf" "$CONFIG/mode" "$CONFIG/runtime.conf" "$CONFIG/runtime.env"
            rmdir -- "$CONFIG" 2>/dev/null || true
        fi
        if (( logs_created )); then mv -T -- "$LOGS" "$backup/failed-logs"; fi
        if (( runtime_created )); then mv -T -- "$PRIVATE_RUNTIME" "$backup/failed-runtime"; fi
        if [[ $mode == isolated ]] && grep -Fxq 'absent /etc/apache2' "$backup/before.txt"; then
            rmdir -- /etc/apache2 2>/dev/null || true
        fi
        printf 'deployment_failed rc=%s backup=%s\n' "$rc" "$backup" >&2
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if (( need_packages )); then
    apt-get -s --no-install-recommends --no-upgrade install "${PACKAGES[@]}" > "$backup/apt-plan.txt"
    grep -E '^0 upgraded, [0-9]+ newly installed, 0 to remove' "$backup/apt-plan.txt"
    if [[ $mode == isolated ]]; then
        declare -A archives=()
        shopt -s nullglob
        for deb in "$deb_dir"/*.deb; do
            [[ -f $deb && ! -L $deb ]]
            package=$(dpkg-deb -f "$deb" Package)
            [[ $package =~ ^[a-z0-9][a-z0-9.+-]+$ && ! ${archives[$package]+present} ]]
            archives[$package]=$deb
        done
        shopt -u nullglob
        mapfile -t install_list < <(awk '/^Inst /{print $2}' "$backup/apt-plan.txt")
        [[ ${#install_list[@]} -gt 0 ]]
        install -d -o root -g root -m 0755 "$PRIVATE_RUNTIME"
        runtime_created=1
        for package in "${install_list[@]}"; do
            deb=${archives[$package]:?archive missing for $package}
            install -m 0600 "$deb" "$backup/package.deb"
            version=$(dpkg-deb -f "$backup/package.deb" Version)
            [[ $(dpkg-deb -f "$backup/package.deb" Package) == "$package" ]]
            expected=$(apt-cache show "$package=$version" | awk '/^SHA256: /{print $2}' | sort -u)
            [[ $expected =~ ^[0-9a-f]{64}$ ]] || { echo "missing_index_checksum $package"; exit 1; }
            printf '%s  %s\n' "$expected" "$backup/package.deb" | sha256sum -c --status
            dpkg-deb -x "$backup/package.deb" "$PRIVATE_RUNTIME"
            rm -f -- "$backup/package.deb"
            printf '%s %s (isolated archive)\n' "$package" "$version"
        done
        install -d -o www-data -g www-data -m 0750 "$modsec_data"
        for program in "$apache_bin" "$modules_dir/mod_security2.so"; do
            dependencies=$(env LD_LIBRARY_PATH="$library_path" ldd "$program")
            if grep -q 'not found' <<< "$dependencies"; then echo 'unresolved_library'; exit 1; fi
        done
    else
        if (( apache_new )); then
            systemctl mask --runtime apache2.service
            masked=1
        fi
        DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Use-Pty=0 -o DPkg::Lock::Timeout=45 \
            --no-install-recommends --no-upgrade install "${PACKAGES[@]}"
        restore_default_unit
    fi
fi
if [[ $mode == apt ]]; then
    for package in "${PACKAGES[@]}"; do dpkg-query -W -f='${Package} ${Version}\n' "$package"; done
fi

mapfile -t loaders < <(find "$crs_dir" -maxdepth 1 -type f -name '*.load' -print | sort)
[[ ${#loaders[@]} -eq 1 ]] || { echo 'expected_one_packaged_crs_loader'; exit 1; }
[[ -r $modsec_dir/modsecurity.conf-recommended ]]
[[ -r $modsec_dir/unicode.mapping ]]
[[ ${loaders[0]##*/} =~ ^[A-Za-z0-9._-]+[.]load$ ]]
install -d -m 0750 -o root -g root "$CONFIG"
config_created=1
install -d -m 0750 -o root -g adm "$LOGS"
logs_created=1
for file in access error audit; do install -o root -g adm -m 0640 /dev/null "$LOGS/$file.log"; done
install -o root -g root -m 0640 "$PROJECT/configs/waf-apache-main.conf" "$CONFIG/apache2.conf"
install -o root -g root -m 0640 "$PROJECT/configs/waf-apache-vhost.conf" "$CONFIG/vhost.conf"
install -o root -g root -m 0640 "$PROJECT/configs/modsecurity-lab.conf" "$CONFIG/modsecurity-lab.conf"
install -o root -g root -m 0750 "$PROJECT/scripts/waf/rollback-waf.sh" "$CONFIG/rollback.sh"
if [[ $mode == isolated ]]; then
    sed -e "s|/etc/modsecurity|$modsec_dir|g" -e "s|/usr/share/modsecurity-crs|$crs_dir|g" \
        "${loaders[0]}" > "$CONFIG/crs-loader.conf"
else
    printf 'Include "%s"\n' "${loaders[0]}" > "$CONFIG/crs-loader.conf"
fi
sed -E \
    -e 's|^([[:space:]]*SecAuditLog[[:space:]]+).*|\1/var/log/lab03-waf/audit.log|' \
    -e "s|^([[:space:]]*SecUnicodeMapFile[[:space:]]+)unicode[.]mapping[[:space:]]+|\\1$modsec_dir/unicode.mapping |" \
    "$modsec_dir/modsecurity.conf-recommended" > "$CONFIG/modsecurity-base.conf"
printf 'Define LAB03_APACHE_ROOT "%s"\nDefine LAB03_MODULES "%s"\nDefine LAB03_MODSEC_DATA "%s"\n' \
    "$apache_root" "$modules_dir" "$modsec_data" > "$CONFIG/runtime.conf"
printf 'LAB03_APACHE_BIN=%s\n' "$apache_bin" > "$CONFIG/runtime.env"
if [[ -n $library_path ]]; then printf 'LD_LIBRARY_PATH=%s\n' "$library_path" >> "$CONFIG/runtime.env"; fi
printf '%s\n' "$mode" > "$CONFIG/mode"
printf '%s\n' "$backup" > "$CONFIG/backup-path"
install -o root -g root -m 0644 "$PROJECT/configs/lab03-waf.service" "$UNIT"
unit_created=1
install -o root -g root -m 0644 "$PROJECT/configs/waf-logrotate.conf" "$ROTATE"
rotate_created=1

apache_cli -t -f "$CONFIG/apache2.conf"
apache_cli -t -f "$CONFIG/apache2.conf" -D DUMP_INCLUDES > "$backup/includes.txt" 2>&1
awk '/\/usr\/share\/modsecurity-crs\/rules\/[^ ]+\.conf/ {n++; if(seen[$NF]++) dup++}
     END {printf "crs_rule_files=%d duplicate_paths=%d\n",n,dup; exit (!n || dup)}' "$backup/includes.txt"
systemctl daemon-reload
systemctl enable --now "$SERVICE"
for attempt in 1 2 3 4 5; do
    if http_get -o "$backup/frontend-after.body" "$FRONTEND"; then break; fi
    sleep 1
done
validate_runtime
http_get -o "$backup/backend-after.body" "$BACKEND"
cmp "$backup/backend-before.body" "$backup/backend-after.body"
cmp "$backup/backend-after.body" "$backup/frontend-after.body"
sha256sum "$backup/backend-after.body" "$backup/frontend-after.body"
/usr/sbin/logrotate -d "$ROTATE" > "$backup/logrotate-check.txt" 2>&1
committed=1
printf 'waf_deployed mode=%s backup=%s\n' "$mode" "$backup"

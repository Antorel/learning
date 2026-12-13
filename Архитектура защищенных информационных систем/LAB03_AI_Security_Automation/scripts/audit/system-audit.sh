#!/usr/bin/env bash
# Read-only Linux inventory and security audit. Run as a normal user; optional
# checks use already available non-interactive sudo. Output contains no hashes,
# passwords, key material, raw security events, process arguments or MAC values.
# Set LC_ALL=C for reproducible output; run with Bash on a systemd Linux host.
set -u
export LC_ALL=C SYSTEMD_COLORS=0 SYSTEMD_PAGER=cat

section() { printf '\n@@ %s\n' "$1"; }
available() { command -v "$1" >/dev/null 2>&1; }
as_admin() {
    if (( EUID == 0 )); then "$@"; else sudo -n "$@"; fi
}
package() {
    local name=$1 record
    if available dpkg-query; then
        record=$(dpkg-query -W -f='${db:Status-Abbrev} ${Version}' "$name" 2>/dev/null) || return 1
        [[ $record == 'ii '* ]] || return 1
        printf '%s %s\n' "$name" "${record:4}"
    elif available rpm; then
        rpm -q --qf '%{NAME} %{VERSION}-%{RELEASE}\n' "$name" 2>/dev/null
    else
        return 1
    fi
}

printf 'AUDIT_BEGIN\n'
section platform
date -u '+utc=%Y-%m-%dT%H:%M:%SZ'
grep -E '^(NAME|VERSION|ID|VERSION_ID|PRETTY_NAME)=' /etc/os-release 2>/dev/null
uname -srm
printf 'virtualization='; systemd-detect-virt 2>/dev/null || true
lscpu | grep -E '^(Architecture|CPU\(s\)|On-line CPU\(s\) list|Model name|Thread\(s\) per core|Core\(s\) per socket|Socket\(s\)|Hypervisor vendor|Virtualization type):'
lscpu -p=CORE,SOCKET | awk '!/^#/ && NF && !seen[$0]++ {n++} END {printf "reported_distinct_cores=%d\n",n}'
uptime -p; cat /proc/uptime
section memory
free -m
swapon --show=NAME,TYPE,SIZE,USED,PRIO --noheadings 2>/dev/null
section storage
lsblk -e 7 -o NAME,TYPE,ROTA,SIZE,FSTYPE,MOUNTPOINTS
df -h -x tmpfs -x devtmpfs -x squashfs -x efivarfs
section network
ip -c=never -br link | awk '{print $1,$2}'
ip -c=never -br -4 address
ip -c=never -6 -br address show scope global | awk '{printf "%s %s global_ipv6_count=%d\n",$1,$2,NF-2}'
ip -c=never -6 -br address show scope link | awk '{printf "%s %s link_ipv6_count=%d\n",$1,$2,NF-2}'
ip -c=never -4 route show
ip -c=never -6 route show default | sed -E 's/(via |src )[0-9a-fA-F:]+/\1[ipv6]/g'
section services
systemctl list-units --type=service --state=active --plain --no-legend 2>/dev/null | awk '{if($1 ~ /^systemd-fsck@dev-disk-by/) $1="systemd-fsck@device-withheld.service"; print $1,$3,$4}'
section listeners
if ! as_admin ss -H -lntup 2>/dev/null; then ss -H -lntup; fi | sed -E 's/pid=[0-9]+/pid=[redacted]/g; s/fd=[0-9]+/fd=[redacted]/g; s/\[[0-9a-fA-F]{0,4}:[0-9a-fA-F:]*[0-9a-fA-F][0-9a-fA-F:]*\]/[ipv6]/g'
section packages
for name in virtualbox openssh-server wazuh-manager wazuh-indexer wazuh-dashboard wazuh-agent filebeat suricata python3 nginx apache2 nftables iptables ufw firewalld apparmor apparmor-utils selinux-policy selinux-policy-targeted audit auditd audispd-plugins sudo sudo-rs libpam-pwquality libpam-modules pam libpwquality fail2ban sshguard usbguard aide unattended-upgrades dnf-automatic; do
    result=$(package "$name") && printf '%s\n' "$result"
done
if available VBoxManage; then printf 'virtualbox_binary='; VBoxManage --version; fi
if available suricata; then suricata -V 2>/dev/null; fi
section privileges
if as_admin true 2>/dev/null; then echo 'admin_access=available'; else echo 'admin_access=unavailable'; fi
for group in sudo wheel adm systemd-journal; do
    entry=$(getent group "$group") || continue
    printf '%s members=%s\n' "$group" "${entry##*:}"
done
getent passwd | awk -F: '$3 == 0 {print "uid0=" $1} $3 >= 1000 && $3 < 60000 && $7 !~ /(nologin|false)$/ {print "interactive=" $1 " shell=" $7}'
if available sudo; then
    sudo -V 2>/dev/null | sed -n '1p'
    if policy=$(sudo -n -l 2>/dev/null); then
        printf '%s\n' "$policy" | awk '/NOPASSWD:/ {n++} /\(ALL([[:space:]]*:[[:space:]]*ALL)?\).*ALL[[:space:]]*$/ {a++} END {printf "sudo_effective_list=yes unrestricted_entries=%d tag_NOPASSWD_entries=%d\n",a,n}'
    else echo 'sudo_effective_list=unavailable'; fi
    if as_admin true 2>/dev/null; then
        check=$(as_admin visudo -c 2>/dev/null); printf 'sudoers_syntax_exit=%s\n' "$?"
        printf '%s\n' "$check" | awk '/parsed OK/ {n++} END {printf "sudoers_parsed_files=%d\n",n}'
    fi
fi
section firewall
for unit in nftables ufw firewalld iptables ip6tables; do
    systemctl show "$unit.service" -p Id -p LoadState -p ActiveState -p UnitFileState --no-pager 2>/dev/null | paste -sd' ' -
done
if available nft; then
    if rules=$(as_admin nft -nn list ruleset 2>/dev/null); then
        printf '%s\n' "$rules" | awk '/^table / || /hook .*policy / {print} /^[[:space:]]*(table|chain) / {next} / counter | accept| drop| reject| jump | goto | dport | ct state | iifname | oifname / {n++} END {printf "nft_rule_lines=%d\n",n}'
    else echo 'nft_ruleset=unavailable'; fi
else echo 'nft_tool=absent'; fi
for bin in iptables ip6tables; do
    if available "$bin"; then
        "$bin" -V
        if rules=$(as_admin "$bin-save" 2>/dev/null); then
            printf '%s\n' "$rules" | awk '/^\*/ {in_filter=$0=="*filter"} in_filter && /^:(INPUT|FORWARD|OUTPUT) / {print $1,$2} in_filter && /^-A / {n++} END {printf "filter_rule_count=%d\n",n}'
        else printf '%s_filter=unavailable\n' "$bin"; fi
    fi
    if available "$bin-legacy-save"; then
        if rules=$(as_admin "$bin-legacy-save" 2>/dev/null); then
            printf '%s\n' "$rules" | awk -v b="$bin-legacy" '/^\*/ {in_filter=$0=="*filter"} in_filter && /^:(INPUT|FORWARD|OUTPUT) / {print b,$1,$2} in_filter && /^-A / {n++} END {printf "%s_filter_rule_count=%d\n",b,n}'
        fi
    fi
done
if available ufw; then as_admin ufw status 2>/dev/null | sed -n '1p'; fi
if available firewall-cmd; then firewall-cmd --state 2>/dev/null; fi
section mac
for path in /sys/module/apparmor/parameters/enabled /sys/fs/selinux/enforce /sys/kernel/security/lsm; do
    if [[ -r $path ]]; then printf '%s=%s\n' "$path" "$(<"$path")"; else printf '%s=not_readable_or_absent\n' "$path"; fi
done
if available aa-status; then
    as_admin aa-status 2>/dev/null | grep -E 'module is loaded|^[0-9]+ (profiles|processes)' || true
fi
if available getenforce; then printf 'getenforce='; getenforce; fi
if available sestatus; then sestatus | grep -E '^(SELinux status|Current mode|Mode from config file|Loaded policy name):'; fi
section ssh
sshd=$(command -v sshd || true); [[ -n $sshd ]] || [[ ! -x /usr/sbin/sshd ]] || sshd=/usr/sbin/sshd
if [[ -n $sshd ]]; then
    sshd_source=effective_global
    if ! effective=$(as_admin "$sshd" -T 2>/dev/null) && ! effective=$("$sshd" -T 2>/dev/null); then
        sshd_source=parsed_global_no_key_check
        effective=$("$sshd" -G 2>/dev/null) || effective=
    fi
    if [[ -n $effective ]]; then
        printf 'sshd_source=%s\n' "$sshd_source"
        printf '%s\n' "$effective" | grep -iE '^(permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|authenticationmethods|permitemptypasswords|usepam|maxauthtries|maxsessions|logingracetime|maxstartups|allowtcpforwarding|x11forwarding|loglevel|hostbasedauthentication|allowusers|allowgroups|denyusers|denygroups) '
        if [[ -n ${SSH_CONNECTION:-} ]]; then
            read -r client_ip client_port server_ip server_port <<< "$SSH_CONNECTION"
            root_cfg=$(as_admin "$sshd" -T -C "user=root,host=$client_ip,addr=$client_ip,laddr=$server_ip,lport=$server_port" 2>/dev/null) && printf '%s\n' "$root_cfg" | awk '/^(permitrootlogin|passwordauthentication|pubkeyauthentication|authenticationmethods) / {print "root_from_session",$0}'
        fi
    else
        echo 'sshd_source=readable_directives_only'
        awk 'tolower($1) ~ /^(include|match|permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|authenticationmethods|permitemptypasswords|usepam|maxauthtries|maxsessions|logingracetime|maxstartups|allowtcpforwarding|x11forwarding|loglevel|hostbasedauthentication|allowusers|allowgroups|denyusers|denygroups)$/ {print FILENAME,$0}' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null
    fi
    shopt -s nullglob
    for conf in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
        if [[ -r $conf ]]; then grep -ihcE '^[[:space:]]*match[[:space:]]' "$conf"; else as_admin grep -ihcE '^[[:space:]]*match[[:space:]]' "$conf" 2>/dev/null; fi
    done | awk '{n+=$1; files++} END {printf "readable_match_sections=%d files_read=%d\n",n,files}'
    shopt -u nullglob
else echo 'sshd=absent'; fi
section authentication
awk '/^[[:space:]]*(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_MIN_LEN|PASS_WARN_AGE|ENCRYPT_METHOD|YESCRYPT_COST_FACTOR|SHA_CRYPT_MIN_ROUNDS|SHA_CRYPT_MAX_ROUNDS|FAILLOG_ENAB|LOGIN_RETRIES|LOGIN_TIMEOUT|UMASK)[[:space:]]/ {print $1,$2}' /etc/login.defs 2>/dev/null
for p in /etc/pam.d/{sshd,login,sudo,common-auth,common-account,common-password,system-auth,password-auth}; do
    [[ -r $p ]] || continue
    awk '$1 !~ /^#/ { for(i=1;i<=NF;i++) if($i ~ /pam_(unix|faillock|pwquality|pwhistory|access|limits|nologin|wheel|sss|duo|google_authenticator)\.so$/) { printf "%s %s %s",FILENAME,$1,$i; for(j=i+1;j<=NF;j++) if($j ~ /^(nullok|try_first_pass|use_authtok|yescrypt|sha512|remember=[0-9]+|retry=[0-9]+|deny=[0-9]+|unlock_time=[0-9]+)$/) printf " %s",$j; print "" } }' "$p"
done
for p in /etc/security/{faillock,pwquality,pwhistory}.conf; do
    [[ -r $p ]] || continue
    awk '/^[[:space:]]*(deny|fail_interval|unlock_time|even_deny_root|root_unlock_time|minlen|minclass|dcredit|ucredit|lcredit|ocredit|enforcing|enforce_for_root|remember)[[:space:]=]/ && $0 !~ /^[[:space:]]*#/ { sub(/[[:space:]]*#.*/, ""); print FILENAME,$0 }' "$p"
done
for account in root "$(id -un)"; do
    info=$(as_admin passwd -S "$account" 2>/dev/null) || info=$(passwd -S "$account" 2>/dev/null) || continue
    printf '%s\n' "$info" | awk '{print "passwd_status",$1,$2,"min=" $4,"max=" $5,"warn=" $6,"inactive=" $7}'
done
section logs_audit
for unit in systemd-journald rsyslog auditd fail2ban sshguard usbguard unattended-upgrades dnf-automatic; do
    systemctl show "$unit.service" -p Id -p LoadState -p ActiveState -p UnitFileState --no-pager 2>/dev/null | paste -sd' ' -
done
for p in /var/log/journal /run/log/journal /var/log/auth.log /var/log/secure /var/log/audit/audit.log; do
    stat -c '%a %U %G %s %n' "$p" 2>/dev/null || as_admin stat -c '%a %U %G %s %n' "$p" 2>/dev/null || true
done
journal_source=privileged
if ! records=$(as_admin journalctl -b -u ssh.service -u sshd.service -n 1000 --no-pager -o cat 2>/dev/null); then
    journal_source=current_user_view
    records=$(journalctl -b -u ssh.service -u sshd.service -n 1000 --no-pager -o cat 2>/dev/null) || journal_source=unavailable
fi
printf 'sshd_journal_source=%s\n' "$journal_source"
if [[ $journal_source != unavailable ]]; then
    printf '%s\n' "$records" | awk 'NF{n++} /Accepted (publickey|password|keyboard-interactive)/{a++} /Failed password|authentication failure|Invalid user/{f++} END{printf "sshd_journal_records=%d matched_success=%d matched_failures=%d\n",n,a,f}'
fi
if available auditctl; then as_admin auditctl -s 2>/dev/null | sed -E 's/^pid [1-9][0-9]*/daemon_pid=[redacted]/'; fi
section kernel
for key in kernel.randomize_va_space kernel.kptr_restrict kernel.dmesg_restrict kernel.unprivileged_bpf_disabled kernel.perf_event_paranoid kernel.yama.ptrace_scope kernel.modules_disabled kernel.kexec_load_disabled kernel.unprivileged_userns_clone kernel.apparmor_restrict_unprivileged_userns fs.suid_dumpable fs.protected_hardlinks fs.protected_symlinks fs.protected_fifos fs.protected_regular net.ipv4.tcp_syncookies net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.default.send_redirects net.ipv4.conf.all.accept_source_route net.ipv4.conf.default.accept_source_route net.ipv6.conf.all.forwarding net.ipv6.conf.all.accept_redirects net.ipv6.conf.default.accept_redirects; do
    sysctl "$key" 2>/dev/null || printf '%s = unavailable\n' "$key"
done
for p in /sys/kernel/security/lockdown /sys/module/lockdown/parameters/lockdown; do
    if [[ -r $p ]]; then printf '%s=' "$p"; cat "$p"; fi
done
if available mokutil; then mokutil --sb-state 2>/dev/null; fi
section updates
systemctl list-timers --all --no-legend --no-pager 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i ~ /(apt-daily|dnf|packagekit|unattended-upgrades).*\.timer$/) print $i,$(i+1)}'
for unit in apt-daily apt-daily-upgrade dnf-makecache dnf-automatic dnf-automatic-install; do
    systemctl show "$unit.timer" -p Id -p LoadState -p ActiveState -p UnitFileState --no-pager 2>/dev/null | paste -sd' ' -
done
if available apt-config; then apt-config dump | grep -E '^APT::Periodic::(Update-Package-Lists|Unattended-Upgrade) ' || true; fi
for p in /var/lib/apt/periodic/update-success-stamp /var/log/apt/history.log /var/log/dnf.log; do stat -c '%y %n' "$p" 2>/dev/null || true; done
section file_permissions
for p in /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d /etc/ssh/sshd_config /etc/ssh/sshd_config.d /etc/ssh/ssh_host_*_key; do
    stat -c '%a %U %G %n' "$p" 2>/dev/null || as_admin stat -c '%a %U %G %n' "$p" 2>/dev/null || true
done
printf '\nAUDIT_END\n'

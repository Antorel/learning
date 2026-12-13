#!/usr/bin/env bash
# Run locally as the regular Kali account, with a verified Windows public key.
set -euo pipefail
umask 077
[[ $EUID != 0 && $# == 1 && -f $1 ]] || { echo 'usage: setup-kali.sh VERIFIED_PUBLIC_KEY'; exit 2; }
mapfile -t lines < "$1"
[[ ${#lines[@]} == 1 && ${lines[0]} =~ ^ssh-ed25519[[:space:]][A-Za-z0-9+/=]+([[:space:]].*)?$ ]]
ssh-keygen -lf "$1"
read -r -p 'Does the fingerprint match the value from Windows? Type yes: ' answer
[[ $answer == yes ]]
[[ ! -L $HOME/.ssh && ! -L $HOME/.ssh/authorized_keys ]]
install -d -m 0700 "$HOME/.ssh"
authorized=$HOME/.ssh/authorized_keys
touch "$authorized"
chmod 0600 "$authorized"
if ! grep -Fxq -- "${lines[0]}" "$authorized"; then
    printf '\n%s\n' "${lines[0]}" >> "$authorized"
fi
sudo systemctl start ssh
systemctl is-active ssh
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub

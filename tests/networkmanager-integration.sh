#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Real NetworkManager/keyfile integration, never the host's network namespace.
set -Eeuo pipefail

if [[ ${1-} != --isolated ]]; then
    [[ $EUID == 0 ]] || {
        echo 'Run as root in a disposable integration runner.' >&2
        exit 1
    }
    for program in unshare mount dbus-daemon NetworkManager nmcli ip jq timeout; do command -v "$program" >/dev/null; done
    root=$(cd -- "$(dirname -- "$0")/.." && pwd)
    temporary=$(mktemp -d)
    trap 'rm -rf -- "$temporary"' EXIT
    unshare --mount --net --pid --fork --mount-proc bash "$0" --isolated "$root" "$temporary" "$(readlink /proc/self/ns/net)"
    exit
fi

root=$2 temporary=$3 original_namespace=$4
[[ $(readlink /proc/self/ns/net) != "$original_namespace" ]] || {
    echo 'Refusing to use the host network namespace.' >&2
    exit 1
}
mount --make-rprivate /
# Ubuntu's vendor keyfile rules can mark dummy interfaces strictly unmanaged,
# even with device.managed=1. Use only this namespace's settings and profiles.
for directory in /etc/NetworkManager /run/NetworkManager /var/lib/NetworkManager /run/dbus \
    /usr/lib/NetworkManager/conf.d /usr/lib/NetworkManager/system-connections; do
    mkdir -p "$directory"
    mount -t tmpfs tmpfs "$directory"
done
mkdir -p /etc/NetworkManager/system-connections /etc/NetworkManager/conf.d
cat >/etc/NetworkManager/NetworkManager.conf <<'CONFIG'
[main]
plugins=keyfile
no-auto-default=*
dns=none
[device]
match-device=*
managed=1
CONFIG
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket
bus_pid=$(dbus-daemon --system --fork --print-pid)
NetworkManager --no-daemon >"$temporary/NetworkManager.log" 2>&1 &
nm_pid=$!
cleanup() {
    result=$?
    if ((result)); then cat "$temporary/NetworkManager.log" >&2; fi
    if declare -F core::end >/dev/null; then core::end; fi
    kill "$nm_pid" "$bus_pid" 2>/dev/null || :
    wait "$nm_pid" 2>/dev/null || :
}
trap cleanup EXIT
for _attempt in {1..100}; do
    if nmcli general status >/dev/null 2>&1; then break; fi
    sleep 0.1
done
nmcli general status
nmcli --version
NetworkManager --version
ip link add octotest0 type dummy
ip link add octotest1 type dummy
nmcli connection add type ethernet ifname octotest0 con-name OctoShield-integration-a connection.autoconnect no ipv4.method disabled ipv6.method disabled
nmcli connection add type ethernet ifname octotest1 con-name OctoShield-integration-b connection.autoconnect no ipv4.method disabled ipv6.method disabled
first=$(nmcli -g connection.uuid connection show OctoShield-integration-a)
second=$(nmcli -g connection.uuid connection show OctoShield-integration-b)

# Load the production backend; only consent is automated for this isolated test.
# No native command, filesystem adapter, or state verification is substituted.
for module in core controls profiles profile_controls office status connections; do
    # shellcheck source=/dev/null
    source "$root/src/lib/$module.sh"
done
CORE_STATE="$temporary/state"
core::begin 'Real NetworkManager integration'
core::confirm() {
    if [[ ${decline_preview:-no} == yes && $* == 'Restore these saved NetworkManager settings?' ]]; then return 1; fi
    printf 'Integration consent: %s\n' "$*"
}

connections::set "$first" autoconnect true
[[ $(nmcli -g connection.autoconnect connection show uuid "$first") == yes ]]
nmcli connection reload
[[ $(nmcli -g connection.autoconnect connection show uuid "$first") == yes ]]
printf 'PASS: actual saved autoconnect survives NetworkManager reload\n'

nmcli connection modify uuid "$second" connection.mdns 2
connections::set "$first" autoconnect false
[[ $(nmcli -g connection.autoconnect connection show uuid "$first") == no ]]
[[ $(nmcli -g connection.mdns connection show uuid "$second") == 2* ]]
if profile_controls::conflict network; then
    echo 'Unrelated external change was silently accepted.' >&2
    exit 1
fi
before=$(profile_controls::_read network)
if profile_controls::restore network; then
    echo 'Unreviewed restore succeeded.' >&2
    exit 1
fi
[[ $(profile_controls::_read network) == "$before" ]]
printf 'PASS: focused save preserves external change; rejected restore preserves tracking\n'

connections::reconcile
profile_controls::conflict network
connections::set "$first" discovery false
[[ $(nmcli -g connection.llmnr connection show uuid "$first") == 0* ]]
[[ $(nmcli -g connection.mdns connection show uuid "$first") == 0* ]]
before=$(profile_controls::_read network)
assignments=$(profiles::state)
native=$(profile_controls::_network_snapshot)
result=0
decline_preview=yes profiles::restore network || result=$?
[[ $result == 3 && $(profiles::state) == "$assignments" ]]
[[ $(profile_controls::_read network) == "$before" && $(profile_controls::_network_snapshot) == "$native" ]]
printf 'PASS: declining the final preview preserves network settings, results and recovery data\n'
profiles::restore network
[[ ! -e $CORE_STATE/profiles/controls/network.json ]]
[[ $(nmcli -g connection.autoconnect connection show uuid "$first") == no ]]
nmcli connection reload
[[ $(nmcli -g connection.mdns connection show uuid "$second") == -1* ]]
printf 'PASS: reviewed reconciliation and standalone baseline restore use real NetworkManager profiles\n'

# A saved Wi-Fi profile is real NetworkManager state even without a radio in CI.
# Verify Wi-Fi-specific fields and persistence; do not claim radio association.
nmcli connection add type wifi ifname octowifi0 con-name OctoShield-integration-wifi ssid OctoShield-integration connection.autoconnect no
wifi=$(nmcli -g connection.uuid connection show OctoShield-integration-wifi)
connections::set "$wifi" autoconnect true
connections::set "$wifi" mac stable
connections::set "$wifi" discovery false
nmcli connection reload
[[ $(nmcli -g connection.autoconnect connection show uuid "$wifi") == yes ]]
[[ $(nmcli -g 802-11-wireless.cloned-mac-address connection show uuid "$wifi") == stable ]]
[[ $(nmcli -g connection.mdns connection show uuid "$wifi") == 0* ]]
profiles::restore network
nmcli connection reload
[[ $(nmcli -g connection.autoconnect connection show uuid "$wifi") == no ]]
printf 'PASS: actual saved Wi-Fi autoconnect, MAC and discovery settings persist and restore; radio association is not tested\n'

# This namespace runs NetworkManager in the foreground, outside systemd.
# Use a fixed invocation ID but real nmcli output across two activations.
(
    # shellcheck disable=SC2317,SC2329
    connections::_nm_instance() { printf '%032d\n' 1; }
    nmcli connection add type dummy ifname octolink0 con-name octolink-test connection.autoconnect no \
        ipv4.method manual ipv4.addresses 192.0.2.9/24 ipv6.method disabled
    nmcli --wait 15 connection up octolink-test
    token=$(connections::activations | awk '$2=="octolink0" {print $3}')
    [[ $token =~ ^[0-9a-f]{64}$ ]]
    nmcli --wait 15 connection down octolink-test
    [[ $(connections::activations) != *"$token"* ]]
    nmcli --wait 15 connection up octolink-test
    renewed=$(connections::activations | awk '$2=="octolink0" {print $3}')
    [[ $renewed =~ ^[0-9a-f]{64}$ && $token != "$renewed" ]]
    printf 'PASS: reconnecting the same saved connection produces a different activation\n'
)

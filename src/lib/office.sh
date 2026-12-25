#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Shared, narrowly scoped office adjustments for both frontends.

office::valid_subnet() {
    [[ ${1-} =~ ^[0-9.]+/[1-9][0-9]?$ ]] && profiles::valid_source "$1"
}

office::valid_uuid() {
    [[ ${1-} =~ ^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$ ]]
}

office::valid_service() {
    case "${1-}" in
        ssh.service | avahi-daemon.service | bluetooth.service | cups.service) return 0 ;;
        *) return 1 ;;
    esac
}

office::firewall() {
    local profile
    core::require_root || return 1
    [[ $# -eq 2 ]] && profiles::valid_port "$1" && office::valid_subnet "$2" || return 1
    profile=$(access::default_profile) || return 1
    access::dispatch allow "$profile" "$1" tcp "$2" any 0
}

office::network() {
    core::require_root || return 1
    [[ $# -eq 1 ]] && office::valid_uuid "$1" || return 1
    connections::set "$1" autoconnect true
}

office::service() {
    local group profile before config checks
    core::require_root || return 1
    [[ $# -eq 1 ]] && office::valid_service "$1" || return 1
    group=$(jq -er --arg unit "$1" 'to_entries[] | select(.value[0]==$unit) | .key' <<<"$PROFILE_SERVICE_GROUPS") || return 1
    profile=$(profiles::active services) || return 1
    if [[ $profile != unmanaged ]]; then
        profiles::apply "$profile" services "$group"
        return
    fi
    # Standalone CLI use must not adopt the other service groups.
    local PROFILE_SERVICE_GROUPS="${PROFILE_SERVICE_GROUPS}"
    PROFILE_SERVICE_GROUPS=$(jq -c --arg g "$group" '{($g):.[$g]}' <<<"$PROFILE_SERVICE_GROUPS") || return 1
    config=$(jq -cn --arg g "$group" '{($g):"enabled"}') || return 1
    before=$(profile_controls::snapshot services) || return 1
    checks=$(profile_controls::_service_checks "$before" "$config" '{}') || return 1
    profile_controls::_required_services "$checks" || return 1
    jq -e 'all(.[]; .verified)' <<<"$checks" >/dev/null && return 0
    core::confirm "Enable $1 and unmask its activation units? Firewall permissions stay unchanged." || return 3
    [[ $(profile_controls::snapshot services) == "$before" ]] || return 1
    profile_controls::_write_services "$checks" || return 1
    before=$(profile_controls::snapshot services) && profile_controls::_satisfies services "$config" "$before" '{}' || return 5
    core::record "OFFICE service $1"
}

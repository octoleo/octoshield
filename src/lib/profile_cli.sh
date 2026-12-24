#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Terminal presentation only; all validation and mutation use the shared API.

profile_cli::input() {
    local prompt=$1 initial=${2-} answer
    if command -v whiptail >/dev/null; then
        whiptail --title OctoShield --inputbox "$prompt" 12 82 "$initial" 3>&1 1>&2 2>&3
    else
        printf '%s [%s]: ' "$prompt" "$initial" >/dev/tty || return 1
        IFS= read -r answer </dev/tty || return 1
        printf '%s\n' "${answer:-$initial}"
    fi
}

profile_cli::choice() {
    local title=$1 answer
    shift
    if command -v whiptail >/dev/null; then
        whiptail --title OctoShield --menu "$title" 24 90 15 "$@" 3>&1 1>&2 2>&3
    else
        printf '\n%s\n' "$title" >/dev/tty || return 1
        while (($#)); do
            printf '  %s: %s\n' "$1" "$2" >/dev/tty || return 1
            shift 2
        done
        printf '> ' >/dev/tty || return 1
        IFS= read -r answer </dev/tty || return 1
        [[ -n $answer ]] || return 1
        printf '%s\n' "$answer"
    fi
}

profile_cli::control() {
    profile_cli::choice 'Choose the protection to change' \
        firewall 'Network firewall' usb 'USB device authorization' \
        network 'Network privacy and discovery' services 'Sharing, printing and Bluetooth' \
        monitor 'Security event monitoring'
}

profile_cli::select() {
    local profiles choices selected
    profiles=$(cli::system profile list) || return 1
    choices=$(jq -c 'map({id,label:(.name+" · "+(.firewall.rules|length|tostring)+" saved ports · monitoring "+
        (if .monitor.enabled then "on" else "off" end))})' <<<"$profiles") || return 1
    selected=$(cli::select_item "$1" "$choices") || return 1
    jq -er .id <<<"$selected"
}

profile_cli::create() {
    local name base mode
    name=$(profile_cli::input 'New profile name (lowercase letters, numbers and hyphens)') || return 0
    [[ -n $name ]] || return 0
    profiles::custom_name "$name" || return 2
    base=$(profile_cli::select 'Copy from profile') || return 0
    mode=$(profile_cli::choice "Copy $base to $name" preferences 'Copy preferences only' transfer 'Also review transferring incoming rules, network exceptions and USB approvals') || return 0
    case "$mode" in
        preferences) cli::system profile create "$name" "$base" preferences ;;
        transfer) cli::system profile create "$name" "$base" ;;
        *) return 2 ;;
    esac
}

profile_cli::setting() {
    local name=$1 settings before after assigned key value index field
    local -A labels=([network.autoconnect]='Wi-Fi autoconnect' [network.discovery]='Local discovery'
        [services.ssh]='Incoming SSH' [services.discovery]='Discovery service' [services.samba]='File sharing'
        [services.remote_desktop]='Remote desktop' [services.printing]=Printing [services.bluetooth]=Bluetooth
        [monitor.enabled]=Monitoring)
    local -a values options
    settings=$(cli::system profile show "$name") || return 1
    before=$(jq -er --args 'select(.fields==$ARGS.positional) |
        [.fields[] as $key | getpath($key|split("."))] | map(tostring) | join(",")' "${PROFILE_SETTINGS[@]}" <<<"$settings") || return 1
    IFS=, read -r -a values <<<"$before"
    assigned=$(jq -r '.assigned|if length>0 then join(", ") else "none" end' <<<"$settings") || return 1
    while :; do
        options=()
        for index in "${!PROFILE_SETTINGS[@]}"; do
            field=${PROFILE_SETTINGS[index]}
            options+=("$index" "${labels[$field]} · ${values[index]}")
        done
        key=$(profile_cli::choice "Editing $name. Assigned protections: $assigned" "${options[@]}" \
            save 'Save and review changes to assigned protections' discard 'Discard changes') || return 0
        case "$key" in
            discard) return 0 ;;
            save)
                after=$(
                    IFS=,
                    printf '%s' "${values[*]}"
                )
                [[ $before != "$after" ]] || return 0
                cli::system profile save "$name" "$before" "$after"
                return
                ;;
            [0-9]) field=${PROFILE_SETTINGS[key]:-} ;;
            *) return 2 ;;
        esac
        case "$field" in
            services.*)
                value=$(profile_cli::choice "${labels[$field]}" baseline 'Restore original service state' \
                    enabled 'Enable and start the installed service' disabled 'Stop and mask the installed service') || continue
                ;;
            network.autoconnect) value=$(profile_cli::choice "${labels[$field]}" true 'Restore original choices' false 'Disable') || continue ;;
            network.discovery | monitor.enabled) value=$(profile_cli::choice "${labels[$field]}" true Enabled false Disabled) || continue ;;
            *) return 2 ;;
        esac
        profiles::validate set "$name" "$field" "$value" || return 2
        values[key]=$value
    done
}

profile_cli::rule_remove() {
    local settings choices selected id
    settings=$(cli::system profile show "$1") || return 1
    choices=$(jq -c '.firewall.rules|map({id,label:("\(.protocol)/\(.port) from \(.source) on \(.interface) · "+
        (if .expires_at==0 then "permanent" else (.expires_at|todateiso8601) end))})' <<<"$settings") || return 1
    selected=$(cli::select_item "Remove one saved port in $1. Use Access to stop sharing now" "$choices") || return 0
    id=$(jq -er .id <<<"$selected") || return 1
    cli::system profile rule-remove "$1" "$id"
}

profile_cli::rule_add() {
    local name=$1 port protocol source interface minutes
    port=$(profile_cli::input 'Incoming destination port (1-65535)' 443) || return 0
    protocol=$(profile_cli::choice 'Network protocol' tcp TCP udp UDP) || return 0
    source=$(profile_cli::input 'Allowed source: an IPv4/IPv6 address or CIDR, or type any') || return 0
    [[ -n $source ]] || return 0
    interface=$(profile_cli::input 'Incoming interface name, or type any') || return 0
    [[ -n $interface ]] || return 0
    minutes=$(profile_cli::input 'Minutes from saving (0 means permanent, apply separately)' 60) || return 0
    cli::system profile rule-add "$name" "$port" "$protocol" "$source" "$interface" "$minutes"
}

profile_cli::menu() {
    core::require_local || return 1
    local action name control result
    while :; do
        action=$(profile_cli::choice 'Profiles: inspect, configure and switch protections' \
            status 'Show verified current status' list 'List all profiles' show 'Show a profile and its rules' \
            apply 'Switch every protection to a profile' override 'Switch one protection to a profile' \
            create 'Create a profile by copying another' setting 'Edit profile preferences together' \
            rule-add 'Save an incoming port for later application' rule-remove 'Remove a saved port' \
            enroll 'Review trusted USB devices for a profile' delete 'Delete an unused custom profile' \
            restore 'Restore original settings for one or all protections' back 'Return') || return 0
        result=0
        case "$action" in
            back) return 0 ;;
            status) cli::status || result=$? ;;
            list) cli::system profile list || result=$? ;;
            restore)
                control=$(profile_cli::choice 'Restore the saved pre-profile baseline' \
                    firewall Firewall usb USB network Network services Services monitor Monitoring all 'All managed protections') || continue
                if [[ $control == all ]]; then
                    cli::system profile restore || result=$?
                else cli::system profile restore "$control" || result=$?; fi
                ;;
            create) profile_cli::create || result=$? ;;
            apply | override | setting | rule-add | rule-remove | enroll | delete | show)
                name=$(profile_cli::select "Select a profile for $action") || continue
                case "$action" in
                    apply) cli::system profile apply "$name" || result=$? ;;
                    override)
                        control=$(profile_cli::control) || continue
                        cli::system profile apply "$name" "$control" || result=$?
                        ;;
                    setting) profile_cli::setting "$name" || result=$? ;;
                    rule-add) profile_cli::rule_add "$name" || result=$? ;;
                    rule-remove) profile_cli::rule_remove "$name" || result=$? ;;
                    enroll) cli::system usb enroll "$name" || result=$? ;;
                    show | delete) cli::system profile "$action" "$name" || result=$? ;;
                esac
                ;;
            *)
                core::log 'Unknown profile action.'
                result=2
                ;;
        esac
        ((result == 0)) || core::log 'Review the operation result above.'
        printf '\nPress Enter to return to profiles. ' >/dev/tty || return 1
        IFS= read -r _ </dev/tty || return 0
    done
}

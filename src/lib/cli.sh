#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Namespaced modules encapsulate behavior; this registry is the dispatch table.

declare -gAr CLI_CONTROLS=(
    [firewall]=controls::apply_firewall [network]=controls::apply_network
    [services]=controls::apply_services
    [updates]=controls::apply_updates [apparmor]=controls::apply_apparmor
    [usb]=usb::apply [monitor]=monitor::apply
)

cli::usage() {
    cat <<'USAGE'
OctoShield 1.3.5 — Ubuntu laptop protection, part of the OctoLeo suite

Usage: octoshield [COMMAND]
  setup                     Guided setup and later adjustments (default)
  install                   Install this checkout and open guided setup
  status                    Inspect protections and listening services
  status --json             Read the verified, freshness-checked status snapshot
  inspect                   Refresh the verified status with administrator access
  profile                   Open the guided profile manager (Whiptail)
  profile list | profile show NAME  List profiles or inspect one profile
  profile create NAME BASE [preferences] Copy with permissions or use preferences only
  profile save NAME OLD NEW Review and save a complete preference edit
  profile delete NAME       Delete an unused custom profile
  profile apply NAME [CONTROL] Switch all protections, or override one
  profile restore [CONTROL] Restore saved original settings
  profile set NAME KEY VALUE Change a profile setting
  profile rule-add NAME PORT PROTO SOURCE INTERFACE MINUTES
                            Save an incoming exception (any source/interface allowed)
  profile rule-remove NAME ID Remove a saved firewall exception
  access                    Guided service access, edit and revoke permissions
  access list [PROFILE]     Inspect grouped firewall permissions as JSON
  access allow PROFILE PORTS PROTO SOURCE INTERFACE MINUTES
                            Review, apply and verify a permission immediately
  access update PROFILE ID PORTS PROTO SOURCE INTERFACE MINUTES|keep
                            Review and replace one permission
                            For a selected LAN use INTERFACE@UUID and MINUTES+disconnect
                            to request early withdrawal. A disconnect can delay cleanup.
  access revoke PROFILE ID  Revoke a permission immediately
  access recover PROFILE    Review and reapply only this saved firewall profile
  access restore            Review and restore the original firewall settings
  access reconcile PROFILE  Review external firewall changes before recovery
  connections               Select a named connection and adjust privacy
  connections list [FROM_UUID]  Inspect details as JSON, continue with next_cursor
  connections set UUID KEY VALUE
                            Change autoconnect, discovery or MAC choice
  connections save UUID TOKEN AUTO DISCOVERY MAC
                            Use restore for the effective preference, accept to save
                            the Ubuntu value as an exception, keep to leave unchanged.
  connections connect UUID TOKEN  Connect an offline entry after review
  connections reconnect UUID [TOKEN] Reconnect after reviewing the interruption
  connections reconcile     Review and accept external saved network changes
  diagnostics               Explain encryption, Docker, forwarding, privacy or services
  diagnostics show TOPIC [OFFSET]  Return one private page of findings as JSON
  containers                Review localhost port bindings for a Compose service
  containers plan ID        Inspect a localhost binding plan as JSON
  containers localize ID TOKEN Apply a reviewed plan as your normal user
  updates check             Check official releases and show upgrade instructions
  apply CONTROL             firewall|network|services use the Conference preset
                            updates|apparmor|usb|monitor use their own controls
  desktop apply|restore|status  Configure, restore or inspect GNOME settings
  usb                       Review connected and remembered devices
  usb list                  List USB devices and authorization state
  usb devices               Read the current attachment tokens as JSON
  usb approve ID TOKEN PROFILE once|profile
  usb revoke ID TOKEN PROFILE block|forget
  usb allow ID [--permanent] Allow once, or remember for the current USB profile
  usb block ID              Block a device
  usb forget ID             Forget this device in the current USB profile and block it
  usb saved                 List remembered devices in the effective USB profile
  usb forget-saved TOKEN PROFILE Remove one reviewed saved device
  usb enroll NAME           Physically review trusted devices for a profile
  monitor enable-desktop    Enable security notifications for this user
  monitor disable-desktop   Disable this user's notifications
  monitor status            Inspect monitor and desktop notification services
  monitor logs|disable      Read collector logs or disable collection
  office                    Guided, narrowly scoped office access changes
  office firewall PORT CIDR Allow one TCP port from a trusted IPv4 subnet
  office network UUID       Enable autoconnect for one saved network
  office service UNIT       Enable and start one supported service
  password                  Change your password using the system passwd tool
  backups [--json]          List private snapshots or recent Activity records
  backup-show ID            Read a private transaction's action history
  repair                    Review and repair known retired OctoShield settings
  recovery                  Show recovery instructions
  --help | --version

Run from your normal GNOME terminal. System changes request sudo; desktop
settings and notifications remain in your own user session. No automatic
weakening occurs when you return to the office. Review each selected change.
USAGE
}

cli::installed_command() {
    case "$OCTOSHIELD_ROOT" in
        /usr/lib/octoshield) printf '/usr/bin/octoshield\n' ;;
        /usr/local/lib/octoshield) printf '/usr/local/bin/octoshield\n' ;;
        *)
            core::die 'Install first: bash src/octoshield install'
            return 1
            ;;
    esac
}

cli::system() {
    # Command substitution captures a menu inventory on stdout. Require the
    # same local terminal on stdin and stderr for these read-only calls.
    case "$1 ${2-}" in
        'profile list' | 'profile show' | 'access list' | 'connections list' | 'diagnostics show' | 'usb devices' | 'usb saved' | 'backups --json')
            if [[ -t 1 ]]; then core::require_local || return 1; else core::require_local >&2 || return 1; fi
            ;;
        *) core::require_local || return 1 ;;
    esac
    # Compatibility route: menus choose actions before acquiring their locks.
    if [[ $1 == office-system ]]; then
        cli::office_system
        return
    fi
    if ((EUID != 0)); then
        local launcher
        launcher=$(cli::installed_command) || return 1
        [[ -x $launcher ]] || {
            core::die 'Install first: bash src/octoshield install'
            return 1
        }
        # Expire the caller's cached timestamp for device authorization.
        if [[ $1 == usb && (${2:-} == allow || ${2:-} == approve) ]]; then
            sudo -k -- "$launcher" "$@"
        else
            sudo -- "$launcher" "$@"
        fi
        return $?
    fi
    core::supported_os || return 1
    if [[ $# == 2 && $1 == backups && $2 == --json ]]; then
        api::activity
        return
    fi
    api::validate "$@" || return 2
    if ! api::mutates "$@"; then
        api::dispatch "$@"
        return
    fi
    core::timeout_program >/dev/null || return 1
    core::begin "$*" || return 1
    local result=0
    api::dispatch "$@" || result=$?
    if declare -F status::refresh >/dev/null; then
        core::refresh_status full >/dev/null 2>&1 || core::log 'Live status refresh failed or timed out; the background collector will retry.'
    fi
    core::finish_change "$result"
}

cli::status() {
    if declare -F status::text >/dev/null && status::text; then return 0; fi
    printf 'Live status is unavailable or stale. Showing a limited direct inspection.\n\n'
    printf 'OctoShield 1.3.5 — inspection (unknown means not verified)\n\n'
    printf 'Operating system: '
    sed -n 's/^PRETTY_NAME=//p' /etc/os-release
    if command -v ufw >/dev/null; then
        if ((EUID == 0)); then
            ufw status verbose || true
        else printf 'Firewall: run sudo ufw status verbose for effective IPv4/IPv6 policy.\n'; fi
    else printf 'Firewall: UFW is not installed.\n'; fi
    printf '\nSystem services:\n'
    local unit state
    for unit in ufw usbguard apparmor octoshield-monitor apt-daily-upgrade.timer ssh.socket ssh avahi-daemon bluetooth cups; do
        state=$(systemctl is-active "$unit" 2>/dev/null) || true
        printf '  %-26s %s\n' "$unit" "${state:-unknown}"
    done
    printf '\nAppArmor kernel enforcement: '
    if [[ -r /sys/module/apparmor/parameters/enabled ]]; then
        cat /sys/module/apparmor/parameters/enabled
    else printf 'unknown\n'; fi
    printf 'Secure Boot: '
    if command -v mokutil >/dev/null; then mokutil --sb-state 2>&1 || true; else printf 'unknown (mokutil is not installed)\n'; fi
    printf '\nBlock-device encryption topology (verify every sensitive filesystem):\n'
    lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINTS 2>/dev/null || true
    printf '\nListening TCP/UDP sockets (review container-published ports too):\n'
    ss -lntu 2>/dev/null || true
    printf '\nNetwork connections:\n'
    if command -v nmcli >/dev/null; then nmcli -f NAME,UUID,TYPE,AUTOCONNECT connection show || true; fi
    printf '\n'
    if ((EUID != 0)); then desktop::status || true; fi
    printf '\nA service being active is not proof of complete protection. See README limits.\n'
}

cli::install() {
    core::require_local || return 1
    if [[ $OCTOSHIELD_ROOT == /usr/lib/octoshield ]]; then
        core::log 'This copy is managed by Debian. Upgrade it with sudo apt install ./octoshield_VERSION_ARCH.deb.'
        return 0
    fi
    if ((EUID == 0)); then
        core::supported_os || return 1
        install::run || return 1
        core::log 'Installed. Run octoshield from your normal GNOME terminal to configure protections.'
    else
        sudo -- bash "$OCTOSHIELD_ROOT/src/octoshield" install --system || return 1
        /usr/local/bin/octoshield setup
    fi
}

cli::setup() {
    core::require_local || return 1
    if [[ $OCTOSHIELD_ROOT != /usr/local/lib/octoshield && $OCTOSHIELD_ROOT != /usr/lib/octoshield ]]; then
        cli::install
        return $?
    fi
    local choice result
    while :; do
        if command -v whiptail >/dev/null; then
            choice=$(whiptail --title 'OctoShield — laptop security' --menu \
                'Select a protection or adjustment. Each system change is reviewed before applying.' 24 88 15 \
                status 'Inspect current security and listening ports' \
                profiles 'Switch and edit presets or custom profiles' \
                access 'Allow web/SSH access, edit or revoke permissions' \
                connections 'Manage named network connections and privacy' \
                diagnostics 'Explain findings and show their configuration sources' \
                containers 'Bind Docker Compose service ports to localhost' \
                updates-check 'Check for a new OctoShield release' \
                firewall 'Apply Conference to the firewall only' \
                usb 'Enroll trusted USB devices and block unknown devices' \
                network 'Apply Conference to network privacy only' \
                services 'Apply Conference to services only' \
                desktop 'Lock GNOME promptly and disable media automount' \
                desktop-restore 'Restore your saved GNOME settings' \
                updates 'Enable automatic security updates' \
                apparmor 'Activate installed AppArmor confinement profiles' \
                monitor 'Enable system security-event monitoring' \
                notifications 'Enable GNOME security notifications' \
                notifications-off 'Disable GNOME security notifications' \
                monitor-status 'Inspect monitoring and notifications' \
                monitor-logs 'Read the collector log' \
                monitor-off 'Disable the system event collector' \
                devices 'Review connected and remembered USB devices' \
                backups 'Review recent private Activity records' \
                repair 'Review and repair known retired OctoShield settings' \
                office 'Allow selected office access without a global reset' \
                password 'Change your user password' \
                recovery 'Read recovery and backup instructions' 3>&1 1>&2 2>&3) || return 0
        else
            printf '\nFirewall, network and services shortcuts apply Conference to that control only.\nChoices: status profiles access connections diagnostics containers updates-check firewall usb network services desktop desktop-restore updates apparmor\nmonitor monitor-status monitor-logs monitor-off notifications notifications-off devices backups repair office password recovery quit\n> '
            IFS= read -r choice || return 0
        fi
        result=0
        case "$choice" in
            quit | '') return 0 ;;
            status) cli::status || result=$? ;;
            profiles) profile_cli::menu || result=$? ;;
            access) cli::access_menu || result=$? ;;
            connections) cli::connections_menu || result=$? ;;
            diagnostics) cli::diagnostics_menu || result=$? ;;
            containers) cli::containers_menu || result=$? ;;
            updates-check) updates::show || result=$? ;;
            desktop) desktop::apply || result=$? ;;
            desktop-restore) desktop::restore || result=$? ;;
            notifications) monitor::enable_desktop || result=$? ;;
            notifications-off) monitor::disable_desktop || result=$? ;;
            monitor-status) monitor::status || result=$? ;;
            monitor-logs) cli::system monitor logs || result=$? ;;
            monitor-off) cli::system monitor disable || result=$? ;;
            backups) cli::backup_menu || result=$? ;;
            repair) cli::system repair || result=$? ;;
            devices) cli::devices || result=$? ;;
            office) cli::office_system || result=$? ;;
            password) cli::password || result=$? ;;
            recovery) cli::recovery || result=$? ;;
            *)
                if [[ -n ${CLI_CONTROLS[$choice]+set} ]]; then
                    cli::system apply "$choice" || result=$?
                else core::log 'Unknown choice.'; fi
                ;;
        esac
        ((result == 0)) || core::log 'Review the operation result above.'
        printf '\nPress Enter to return to the menu. '
        IFS= read -r _ || return 0
    done
}

cli::devices() {
    local inventory choices device action profile token id
    core::require_local || return 1
    printf '\n1) Connected devices\n2) Remembered approvals, including unplugged devices\n3) Set up or resume USB protection\nChoice (empty returns): '
    IFS= read -r action || return 1
    case "$action" in
        '') return 0 ;;
        1)
            inventory=$(cli::system usb devices) || {
                core::die 'Cannot inspect connected devices. Check USB protection or resume setup.'
                return 1
            }
            choices=$(jq -c 'map(.label += " · \(.functions) · port \(.port) · \(.state) · \(.profile)" +
                (if .remembered then " (remembered)" elif .state=="allowed" then " (temporary)" else "" end))' <<<"$inventory") || return 1
            device=$(cli::select_item 'Connected device' "$choices") || return 0
            id=$(jq -er .id <<<"$device") || return 1
            token=$(jq -er .token <<<"$device") || return 1
            profile=$(jq -er .profile <<<"$device") || return 1
            printf '1) Allow until unplug, restart or profile switch\n2) Remember in %s\n3) Block now, retain saved approval\n4) Forget and block\nEnter leaves the device unchanged. Choice: ' "$profile"
            IFS= read -r action || return 1
            case "$action" in
                '') return 0 ;;
                1) cli::system usb approve "$id" "$token" "$profile" once ;;
                2) cli::system usb approve "$id" "$token" "$profile" profile ;;
                3) cli::system usb revoke "$id" "$token" "$profile" block ;;
                4) cli::system usb revoke "$id" "$token" "$profile" forget ;;
                *) return 2 ;;
            esac
            ;;
        2)
            inventory=$(cli::system usb saved) || return 1
            profile=$(jq -er .profile <<<"$inventory") || return 1
            choices=$(jq -c '.saved|map(.label=(if .label=="" then .vendor_product else .label end)
                +" · "+.functions+" · port "+.port+(if .connected then " · connected" else " · unplugged" end))' <<<"$inventory") || return 1
            device=$(cli::select_item "Forget approval in $profile" "$choices") || return 0
            token=$(jq -er .token <<<"$device") || return 1
            cli::system usb forget-saved "$token" "$profile"
            ;;
        3) cli::system apply usb ;;
        *) return 2 ;;
    esac
}

cli::backup_menu() {
    local document choices selected identifier
    document=$(cli::system backups --json) || return 1
    if jq -e .incomplete <<<"$document" >/dev/null; then core::log 'Only recent verified records are shown.'; fi
    choices=$(jq -c '.records|map({id,label:(.id[:8]+" "+.id[9:15]+" UTC · "+.action+" · "+.outcome)})' <<<"$document") || return 1
    selected=$(cli::select_item 'Activity record (a log alone cannot restore settings)' "$choices") || return 0
    identifier=$(jq -er .id <<<"$selected") || return 1
    api::valid_backup_id "$identifier" || return 2
    cli::system backup-show "$identifier"
}

cli::password() {
    ((EUID != 0)) || {
        core::die 'Run password changes from your normal user session.'
        return 1
    }
    core::require_local || return 1
    passwd
}

cli::office_system() {
    local choice
    printf '\n1) Manage firewall access\n2) Manage connection privacy\n3) Enable and start a service (firewall access is separate)\nChoice: '
    IFS= read -r choice || return 1
    case "$choice" in
        1) cli::access_menu ;;
        2) cli::connections_menu ;;
        3)
            printf '1) SSH   2) Local discovery   3) Bluetooth   4) Printing\nChoice or unit name (empty returns): '
            IFS= read -r choice || return 1
            case "$choice" in
                '') return 0 ;;
                1) choice=ssh.service ;;
                2) choice=avahi-daemon.service ;;
                3) choice=bluetooth.service ;;
                4) choice=cups.service ;;
            esac
            office::valid_service "$choice" || return 2
            cli::system office service "$choice"
            ;;
        *) return 1 ;;
    esac
}

# Menus use short numeric choices. Device-provided labels are display text,
# never shell input, and control/formatting characters are removed for terminals.
cli::safe_text() {
    jq -r 'gsub("[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u206f]"; " ")'
}
cli::select_item() {
    local prompt=$1 items=$2 count choice
    count=$(jq -er 'select(type=="array")|length' <<<"$items") || return 1
    ((count > 0 && count <= 512)) || {
        core::log 'No selectable items were found.' >&2
        return 1
    }
    jq -r 'to_entries[] | "\(.key+1)) " + (.value.label|gsub("[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u206f]";" "))' <<<"$items" >&2 || return 1
    printf '%s (empty cancels): ' "$prompt" >&2
    IFS= read -r choice || return 1
    [[ -n $choice ]] || return 1
    if [[ ! $choice =~ ^[1-9][0-9]{0,2}$ ]] || ((10#$choice > count)); then
        core::log 'Choose a number from the list.' >&2
        return 1
    fi
    jq -c --argjson index "$((10#$choice - 1))" '.[$index]' <<<"$items"
}

cli::access_menu() {
    local document profile action selected identifier='' ports protocol=tcp source interface minutes networks choices scope transaction
    local disconnect=y answer default_duration=60
    core::require_local || return 1
    document=$(cli::system access list) || return 1
    profile=$(jq -er '.profile' <<<"$document") || return 1
    printf '\nFirewall profile: %s\n' "$profile"
    jq '.summary' <<<"$document" | cli::safe_text || return 1
    jq '.recovery.observed.summary//"Native inspection unavailable."' <<<"$document" | cli::safe_text || return 1
    jq '.recovery.message//"No earlier operation details are available."' <<<"$document" | cli::safe_text || return 1
    document=$(jq -c '.rules |= map(.label += (" · "+(.protocol//"")+" "+(.ports//"")+" · "+.state+", from "+.source+" on "+.interface+" · "+
        (if .expires_at == 0 then "until revoked" else try (.expires_at|todateiso8601) catch "expiry unavailable" end) +
        (if .stop_on_disconnect then " · Stop on disconnect" else "" end)))' <<<"$document") || return 1
    jq -c '.rules[].label' <<<"$document" | cli::safe_text || return 1
    printf '\n1) Allow a service\n2) Edit a permission\n3) Stop sharing (new connections only)\n4) Inspect current firewall\n5) Review and apply selected firewall profile\n6) Restore original firewall settings\n7) Review external firewall changes\n8) Inspect last firewall change\nChoice (empty returns): '
    IFS= read -r action || return 1
    [[ -n $action ]] || return 0
    case "$action" in
        1 | 2)
            jq -e '.ready==true' <<<"$document" >/dev/null || {
                core::die 'Firewall recovery is required before editing permissions. Use the recovery choices in this menu.'
                return 1
            }
            ;;
        4)
            cli::system access list "$profile"
            return
            ;;
        5)
            cli::system access recover "$profile"
            return
            ;;
        6)
            cli::system access restore
            return
            ;;
        7)
            cli::system access reconcile "$profile"
            return
            ;;
        8)
            transaction=$(jq -r '.recovery.transaction//""' <<<"$document") || return 1
            profiles::valid_transaction "$transaction" || {
                core::die 'No verified transaction reference is available for this older result. Inspect Recovery and the saved change records.'
                return 1
            }
            cli::system backup-show "$transaction"
            return
            ;;
    esac
    case "$action" in
        1) action=allow ;;
        2 | 3)
            choices=$(jq -c --arg action "$action" '[.rules[] | select($action!="3" or .state=="active")]' <<<"$document") || return 1
            jq -e 'length>0' <<<"$choices" >/dev/null || {
                core::die 'No matching permission is available. Inspect the firewall before retrying.'
                return 1
            }
            selected=$(cli::select_item 'Permission' "$choices") || return 0
            identifier=$(jq -er .id <<<"$selected") || return 1
            if [[ $action == 3 ]]; then
                cli::system access revoke "$profile" "$identifier"
                return
            fi
            action=update
            default_duration=keep
            if jq -e '.stop_on_disconnect' <<<"$selected" >/dev/null; then
                printf 'Keep expiry retains disconnect cleanup. For a new timer with cleanup, select a local network again.\n'
            else disconnect=n; fi
            ;;
        *) return 2 ;;
    esac
    printf '\n1) Web server — HTTP + HTTPS (TCP 80,443)\n2) Incoming SSH (TCP 22)\n3) Custom ports\nService: '
    IFS= read -r selected || return 1
    case "$selected" in
        '') return 0 ;;
        1) ports=80,443 ;;
        2) ports=22 ;;
        3)
            printf 'Ports separated by commas: '
            IFS= read -r ports || return 1
            printf 'Protocol (tcp or udp): '
            IFS= read -r protocol || return 1
            ;;
        *) return 2 ;;
    esac
    printf '\nWho may connect?\n1) Devices on a selected local network\n2) A specific address or subnet\n3) Any source (all reachable networks)\nScope: '
    IFS= read -r scope || return 1
    case "$scope" in
        '') return 0 ;;
        1)
            printf 'The subnet and interface may recur elsewhere. Stop sharing before switching networks.\n'
            networks=$(cli::system connections list) || return 1
            choices=$(jq -c '[.connections[]|select(.active and .lan_candidate and .uuid) as $c|.subnets[]|{source:.,interface:($c.interface+"@"+$c.uuid),label:($c.name+" · "+$c.interface+" · "+.)}]' <<<"$networks") || return 1
            selected=$(cli::select_item 'Network and address family' "$choices") || return 0
            source=$(jq -er .source <<<"$selected") interface=$(jq -er .interface <<<"$selected") || return 1
            ;;
        2)
            printf 'Source IPv4/IPv6 address or CIDR: '
            IFS= read -r source || return 1
            [[ $source != any ]] || return 2
            printf 'Incoming interface (or any): '
            IFS= read -r interface || return 1
            [[ $interface != *@* ]] || return 2
            ;;
        3) source=any interface=any ;;
        *) return 2 ;;
    esac
    printf 'Duration in minutes (Enter = %s, 0 = permanent): ' "${default_duration/keep/keep current expiry}"
    IFS= read -r minutes || return 1
    minutes=${minutes:-$default_duration}
    [[ $minutes != *+* ]] || return 2
    if [[ $scope == 1 && $minutes =~ ^[1-9][0-9]{0,4}$ ]]; then
        printf 'Unexpected disconnects can delay cleanup. The timer still limits access.\n'
        printf 'Stop sharing when this network disconnects? '
        if [[ $disconnect == y ]]; then printf '[Y/n] '; else printf '[y/N] '; fi
        IFS= read -r answer || return 1
        case ${answer:-$disconnect} in
            [yY] | [yY][eE][sS]) minutes+=+disconnect ;;
            [nN] | [nN][oO]) ;;
            *) return 2 ;;
        esac
    fi
    local -a request=("$action" "$profile" ${identifier:+"$identifier"} "$ports" "$protocol" "$source" "$interface" "$minutes")
    access::validate "${request[@]}" || return 2
    cli::system access "${request[@]}"
}

cli::connections_menu() {
    local document choices selected uuid action token field value activation
    local -a edits=() fields=('Automatic connection (1 on, 2 off)' 'Local discovery (1 on, 2 off)')
    core::require_local || return 1
    local cursor=''
    while :; do
        document=$(cli::system connections list ${cursor:+"$cursor"}) || return 1
        jq -c '"Network profile: "+.profile,
            (if (.next_cursor//"")!="" then "More saved connections are available." elif .incomplete then "Some connections or active settings could not be inspected." else empty end),
            (.connections as $rows | .findings[]? as $f |
              (if $f.uuid=="" then "Shared NetworkManager settings" else (first($rows[]|select(.uuid==$f.uuid)|.name)//$f.uuid) end)
              +" · "+$f.field+" · expected "+$f.expected+", saved "+$f.saved)' <<<"$document" | cli::safe_text || return 1
        choices=$(jq -c '(.findings//[]|map(.uuid)) as $affected |
            (.connections|sort_by(.uuid as $id|($affected|index($id))==null)|map(.label=(.name+" · "+.type+" · "+
                (if .active then .interface elif .active_known then "offline" else "active status unknown" end)))) +
            [{label:"Review external changes to tracking only"}] +
            (if (.next_cursor//"")!="" then [{label:"Next connections",cursor:.next_cursor}] else [] end) +
            (if (.cursor//"")!="" then [{label:"First connections",cursor:""}] else [] end)' <<<"$document") || return 1
        selected=$(cli::select_item 'Network or review action' "$choices") || return 0
        jq -e 'has("cursor")' <<<"$selected" >/dev/null || break
        cursor=$(jq -er '.cursor' <<<"$selected") || return 1
    done
    if ! jq -e 'has("uuid")' <<<"$selected" >/dev/null; then
        cli::system connections reconcile
        return
    fi
    uuid=$(jq -er .uuid <<<"$selected") || return 1
    token=$(jq -er .token <<<"$selected") || return 1
    jq -c '"Automatic connection: "+.autoconnect,"Discovery: mDNS "+.mdns+", LLMNR "+.llmnr,
        (if .type=="wifi" or .type=="802-11-wireless" then "MAC choice: "+.mac else empty end),
        .runtime.summary' <<<"$selected" | cli::safe_text || return 1
    activation=$(jq -r 'if .active_known and .active==false then "connect" elif .active and .runtime.reconnect then "reconnect" else "" end' <<<"$selected") || return 1
    printf '\n1) Edit saved choices together\n'
    if [[ -n $activation ]]; then printf '2) %s now\n' "${activation^}"; fi
    printf 'Choice (empty returns): '
    IFS= read -r action || return 1
    case "$action" in
        '') return 0 ;;
        1) ;;
        2)
            [[ -n $activation ]] || return 2
            cli::system connections "$activation" "$uuid" "$token"
            return
            ;;
        *) return 2 ;;
    esac
    if jq -e '.type=="wifi" or .type=="802-11-wireless"' <<<"$selected" >/dev/null; then fields+=('Wi-Fi MAC (1 stable, 2 hardware)'); fi
    if [[ $(jq -r .profile <<<"$document") != unmanaged ]]; then
        printf 'Type r to restore the profile preference, or k to keep the Ubuntu value as an exception.\n'
    fi
    printf 'Choose a value to save it. Enter leaves a field unchanged. Type q to cancel.\n'
    for field in "${fields[@]}"; do
        printf '%s: ' "$field"
        IFS= read -r value || return 1
        case "$value" in
            q) return 0 ;;
            '') edits+=(keep) ;;
            r) edits+=(restore) ;;
            k) edits+=(accept) ;;
            1) edits+=(true) ;;
            2) edits+=(false) ;;
            *) return 2 ;;
        esac
    done
    case ${edits[2]-} in true) edits[2]=stable ;; false) edits[2]=permanent ;; esac
    [[ ${edits[0]}${edits[1]}${edits[2]:-keep} != keepkeepkeep ]] || return 0
    cli::system connections save "$uuid" "$token" "${edits[0]}" "${edits[1]}" "${edits[2]:-keep}"
}

cli::diagnostics_menu() {
    local topic document offset=0 answer
    core::require_local || return 1
    printf '\n1) Disk encryption\n2) Docker published ports\n3) Network forwarding\n4) Connection privacy\n5) Secure Boot\n6) Thunderbolt\n7) System sharing services\nTopic (empty returns): '
    IFS= read -r topic || return 1
    case "$topic" in '') return 0 ;; 1) topic=disk_encryption ;; 2) topic=containers ;; 3) topic=forwarding ;; 4) topic=network ;; 5) topic=secure_boot ;; 6) topic=thunderbolt ;; 7) topic=services ;; *) return 2 ;; esac
    while :; do
        document=$(cli::system diagnostics show "$topic" "$offset") || return 1
        jq -r '[.title,.summary, (.findings[]|"\n"+.title+" ["+.state+"]",.detail,(if .source!="" then "Source: "+.source else empty end),(if .action!="" then "Next step: "+.action else empty end))][]|gsub("[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u206f]";" ")' <<<"$document" || return 1
        offset=$(jq -r '.next_offset//empty' <<<"$document") || return 1
        [[ -n $offset ]] || break
        printf 'More findings are available. Next page? [y/N] '
        IFS= read -r answer || break
        [[ $answer == [yY] ]] || break
    done
}

cli::containers_menu() {
    local document choices selected identifier plan token offset=0
    core::require_local || return 1
    ((EUID != 0)) || {
        core::die 'Run container repairs as your normal desktop user, without sudo.'
        return 1
    }
    while :; do
        document=$(cli::system diagnostics show containers "$offset") || return 1
        choices=$(jq -c '([.findings[]|select(.fix=="localize")|select((.container_id//"")|test("^[a-f0-9]{64}$"))|{id:.container_id,label:.title}]|unique_by(.id))
            + (if .next_offset then [{id:"next",label:"Next page"}] else [] end)' <<<"$document") || return 1
        selected=$(cli::select_item 'Service to review for localhost port bindings' "$choices") || return 0
        identifier=$(jq -er .id <<<"$selected") || return 1
        [[ $identifier == next ]] || break
        offset=$(jq -er .next_offset <<<"$document") || return 1
    done
    plan=$(containers::dispatch plan "$identifier") || return 1
    jq -c '"Current bindings",.current[],"Proposed bindings",.proposed[],
        "Applied configuration (private, may contain secrets): "+.snapshot_path' <<<"$plan" | cli::safe_text || return 1
    token=$(jq -er '.token' <<<"$plan") || return 1
    containers::dispatch localize "$identifier" "$token"
}

cli::valid_subnet() {
    office::valid_subnet "$@"
}

cli::recovery() {
    cat "$OCTOSHIELD_ROOT/docs/recovery.md"
}

cli::main() {
    local command=${1:-setup}
    (($# == 0)) || shift
    case "$command" in
        --help | -h | help)
            (($# == 0)) || return 2
            cli::usage
            ;;
        --version)
            (($# == 0)) || return 2
            printf 'OctoShield 1.3.5\n'
            ;;
        status)
            if [[ $# -eq 1 && $1 == --json ]]; then
                status::read
            elif (($# == 0)); then
                cli::status
            else return 2; fi
            ;;
        profile)
            if (($# == 0)); then
                profile_cli::menu
            else
                profiles::validate "$@" || return 2
                cli::system profile "$@"
            fi
            ;;
        access | connections | diagnostics)
            if (($# == 0)); then
                "cli::${command}_menu"
            else
                "${command}::validate" "$@" || return 2
                cli::system "$command" "$@"
            fi
            ;;
        containers)
            core::require_local || return 1
            if (($# == 0)); then
                cli::containers_menu
            else
                containers::validate "$@" || return 2
                containers::dispatch "$@"
            fi
            ;;
        inspect | repair)
            (($# == 0)) || return 2
            cli::system "$command"
            ;;
        updates)
            [[ $# -eq 1 && $1 == check ]] || return 2
            updates::show
            ;;
        setup | password | recovery)
            (($# == 0)) || return 2
            "cli::$command"
            ;;
        install)
            [[ $# -eq 0 || ($# -eq 1 && $1 == --system && $EUID -eq 0) ]] || return 2
            cli::install
            ;;
        apply)
            [[ $# -eq 1 && -n ${CLI_CONTROLS[$1]+set} ]] || {
                cli::usage
                return 2
            }
            cli::system apply "$1"
            ;;
        desktop)
            [[ $# -eq 1 && ($1 == apply || $1 == restore || $1 == status) ]] || return 2
            core::require_local || return 1
            "desktop::$1"
            ;;
        usb)
            if (($# == 0)); then
                cli::devices
            else
                api::validate usb "$@" || return 2
                cli::system usb "$@"
            fi
            ;;
        monitor)
            [[ $# -eq 1 ]] || return 2
            case "$1" in
                enable-desktop) monitor::enable_desktop ;;
                disable-desktop) monitor::disable_desktop ;;
                status) monitor::status ;;
                logs | disable) cli::system monitor "$1" ;;
                run)
                    core::require_root || return 1
                    monitor::run
                    ;;
                *) return 2 ;;
            esac
            ;;
        office)
            if (($# == 0)); then
                cli::office_system
            else
                api::validate office "$@" || return 2
                cli::system office "$@"
            fi
            ;;
        office-system)
            (($# == 0 && EUID == 0)) || return 2
            cli::office_system
            ;;
        backups | backup-show)
            if [[ $command != backups || $# != 1 || $1 != --json ]]; then api::validate "$command" "$@" || return 2; fi
            cli::system "$command" "$@"
            ;;
        user-api) user_api::main "$@" ;;
        *)
            core::die "Unknown command: $command (use --help)"
            return 2
            ;;
    esac
}

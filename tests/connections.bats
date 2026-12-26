#!/usr/bin/env bats
# SPDX-License-Identifier: Apache-2.0
# shellcheck disable=SC1091,SC2317,SC2329
load 'fixtures.sh'

setup() {
    bats_require_minimum_version 1.5.0
    source "$BATS_TEST_DIRNAME/../src/lib/core.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/profiles.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/profile_controls.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/office.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/status.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/connections.sh"
    CORE_STATE="$BATS_TEST_TMPDIR/state"
    PROFILE_ETC="$BATS_TEST_TMPDIR/etc"
    PROFILE_RUN="$BATS_TEST_TMPDIR/run"
    CONNECTIONS_SYS="$BATS_TEST_TMPDIR/sys"
    CONNECTIONS_LIB="$BATS_TEST_TMPDIR/lib"
    mkdir -m700 "$CORE_STATE"
    mkdir -p "$PROFILE_ETC/NetworkManager/system-connections" "$PROFILE_RUN/NetworkManager/system-connections" "$CONNECTIONS_SYS/class/net/wlan0/device"
    printf '3\n' >"$CONNECTIONS_SYS/class/net/wlan0/ifindex"
    UUID=11111111-1111-1111-1111-111111111111
    SECOND=22222222-2222-2222-2222-222222222222
    NET="$BATS_TEST_TMPDIR/network.json"
    CALLS="$BATS_TEST_TMPDIR/calls"
    printf '[{"uuid":"%s","name":"Office Wi-Fi","type":"802-11-wireless","interface":"wlan0","autoconnect":"yes","llmnr":"0","mdns":"0","mac":"stable"},{"uuid":"%s","name":"Docker virtual cable","type":"802-3-ethernet","interface":"veth0","autoconnect":"yes","llmnr":"0","mdns":"0","mac":""}]\n' "$UUID" "$SECOND" >"$NET"
    printf '[connection]\nid=Office Wi-Fi\nuuid=%s\n[wifi-security]\npsk=DO-NOT-EXPOSE\n' "$UUID" >"$PROFILE_ETC/NetworkManager/system-connections/office.nmconnection"
    : >"$CALLS"
    FAIL='' APPLIED_LLMNR=0 APPLIED_MDNS=0 RESOLVED_LLMNR=no RESOLVED_MDNS=no APPROVE=yes
    RESOLVED_LINK=/org/freedesktop/resolve1/link/_33
    core::require_root() { :; }
    controls::local_console() { :; }
    core::confirm() { [[ $APPROVE == yes ]]; }
    core::log() { :; }
    core::die() {
        printf '%s\n' "$*" >&2
        return 1
    }
    core::record() { printf 'record %s\n' "$*" >>"$CALLS"; }
    core::backup() { printf 'backup %s\n' "$*" >>"$CALLS"; }
    core::write_file() {
        mkdir -p "${1%/*}"
        cat >"$1"
        chmod "$2" "$1"
    }
    connections::_run() { "$@"; }
    chown() { :; }
    fixture::unprivileged_install
    fixture::root_metadata
    profiles::_secure_file() {
        [[ ! -L $1 ]] || return 1
        if [[ ${2-} == directory ]]; then [[ -d $1 && $(stat -c %a "$1") == 700 ]]; else [[ -f $1 && $(stat -c %a "$1") == 600 ]]; fi
    }
    nmcli() {
        local field uuid property value temporary
        case "$*" in
            '--terse --fields UUID connection show') jq -r '.[].uuid' "$NET" ;;
            '--terse --fields UUID,TYPE connection show') jq -r '.[]|.uuid+":"+.type' "$NET" ;;
            '--terse --fields connection,802-11-wireless,802-11-wireless-security,802-3-ethernet,802-1x,ipv4,ipv6,proxy connection show uuid '*) jq -c --arg uuid "${*: -1}" '.[]|select(.uuid==$uuid)' "$NET" ;;
            '--terse --escape no --fields UUID,DEVICE connection show --active')
                [[ $FAIL != active ]] || return 1
                jq -r '.[]|select(.interface!="")|.uuid+":"+.interface' "$NET"
                ;;
            '--escape no -g '* | '-g '*)
                if [[ $1 == --escape ]]; then shift 2; fi
                field=$2 uuid=${*: -1}
                property=${field#connection.}
                [[ $field != 802-11-wireless.cloned-mac-address ]] || property=mac
                [[ $property != id ]] || property=name
                jq -r --arg uuid "$uuid" --arg property "$property" '.[]|select(.uuid==$uuid)|.[$property]' "$NET"
                ;;
            'connection modify uuid '*)
                printf 'nmcli %s\n' "$*" >>"$CALLS"
                [[ $FAIL != modify ]] || return 1
                [[ $FAIL != ignored ]] || return 0
                uuid=$4
                shift 4
                while (($#)); do
                    property=${1#connection.} value=$2
                    [[ $1 != 802-11-wireless.cloned-mac-address ]] || property=mac
                    temporary="$NET.tmp"
                    jq --arg uuid "$uuid" --arg property "$property" --arg value "$value" 'map(if .uuid==$uuid then .[$property]=$value else . end)' "$NET" >"$temporary" && mv "$temporary" "$NET"
                    shift 2
                done
                ;;
            '--wait 30 connection up uuid '*)
                printf 'reconnect %s\n' "$*" >>"$CALLS"
                if [[ ${ACTIVATE:-no} == yes ]]; then jq '.[0].interface="wlan0"' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"; fi
                ;;
            'general reload conf') printf 'reload configuration\n' >>"$CALLS" ;;
            *)
                printf 'Unexpected nmcli: %s\n' "$*" >&2
                return 1
                ;;
        esac
    }
    ip() { printf '[{"addr_info":[{"family":"inet","local":"192.168.25.42","prefixlen":24,"scope":"global"}]}]\n'; }
    busctl() {
        [[ $FAIL != bus ]] || return 1
        case "$*" in
            *'GetDeviceByIpIface s '*) printf '{"type":"o","data":["/org/freedesktop/NetworkManager/Devices/3"]}\n' ;;
            *'GetAppliedConnection u 0') printf '{"type":"a{sa{sv}}t","data":[{"connection":{"uuid":{"type":"s","data":"%s"},"llmnr":{"type":"i","data":%s},"mdns":{"type":"i","data":%s}},"802-11-wireless":{"assigned-mac-address":{"type":"s","data":"stable"}}},1]}\n' "$UUID" "$APPLIED_LLMNR" "$APPLIED_MDNS" ;;
            *'call org.freedesktop.resolve1 /org/freedesktop/resolve1 org.freedesktop.resolve1.Manager GetLink i '*)
                printf '%s\n' "${*: -1}" >>"$BATS_TEST_TMPDIR/lookups"
                [[ $FAIL != resolver ]] || return 1
                printf '{"type":"o","data":["%s"]}\n' "$RESOLVED_LINK"
                ;;
            *"get-property org.freedesktop.resolve1 $RESOLVED_LINK org.freedesktop.resolve1.Link LLMNR") printf '{"type":"s","data":"%s"}\n' "$RESOLVED_LLMNR" ;;
            *"get-property org.freedesktop.resolve1 $RESOLVED_LINK org.freedesktop.resolve1.Link MulticastDNS") printf '{"type":"s","data":"%s"}\n' "$RESOLVED_MDNS" ;;
            *) return 1 ;;
        esac
    }
}

@test 'connection list provides names actual files and physical LAN scope without secrets' {
    run connections::list
    [ "$status" -eq 0 ]
    jq -e '.kind=="connections" and .profile=="unmanaged" and .connections[0].name=="Office Wi-Fi" and .connections[0].lan_candidate and .connections[0].subnets==["192.168.25.0/24"] and (.connections[0].source_files[0]|endswith("office.nmconnection")) and (.connections[1].lan_candidate|not)' <<<"$output"
    [[ $output != *DO-NOT-EXPOSE* ]]
}

@test 'connected networks appear first without mixing up source files' {
    jq '.[0].interface=""' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    connections::list | jq -e --arg id "$SECOND" '.connections[0].uuid==$id and .connections[0].source_files==[]
        and (.connections[1].source_files[0]|endswith("office.nmconnection"))'
}

@test 'validation permits only fixed per-connection settings and proper UUIDs' {
    connections::validate set "$UUID" discovery false
    connections::validate set "$UUID" mac permanent
    run ! connections::validate set "$UUID" connection.password secret
    run ! connections::validate set '--help' discovery false
    run ! connections::validate set "$UUID" mac 'stable;touch /tmp/no'
    run ! connections::validate reconnect "$UUID" extra
}

@test 'LAN scopes normalize both address families without broadening to every network' {
    [ "$(profiles::network 192.168.25.42/24)" = 192.168.25.0/24 ]
    [ "$(profiles::network 2001:db8::42/64)" = 2001:db8:0:0:0:0:0:0/64 ]
    [ "$(profiles::network fd12:1234:5678:9abc::1/56)" = fd12:1234:5678:9a00:0:0:0:0/56 ]
    run ! profiles::network 0.0.0.0/0
    run ! profiles::network ::/0
    run ! profiles::network 192.168.25.42
    run ! profiles::network any
}

@test 'applied privacy and resolver verification differs from saved-only checks' {
    run connections::_connection "$UUID" "$UUID:wlan0"
    [ "$status" -eq 0 ]
    jq -e '.runtime.state=="verified"' <<<"$output"
    APPLIED_LLMNR=2
    run connections::_connection "$UUID" "$UUID:wlan0"
    jq -e '.runtime.state=="pending" and (.runtime.summary|contains("Reconnect"))' <<<"$output"
}

@test 'a remembered discovery allowance stays verified when Ubuntu limits discovery' {
    jq '.[1].interface=""' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    managed_network office
    connections::set "$UUID" discovery true
    APPLIED_LLMNR=2 APPLIED_MDNS=2 RESOLVED_LLMNR=resolve RESOLVED_MDNS=no
    : >"$CALLS"
    profile_controls::verify network | jq -e '.state=="active"'
    connections::list | jq -e '.findings==[] and (.connections[0] |
        .review==false and .runtime.state=="verified" and .runtime.reconnect==false
        and (.runtime.summary|contains("LLMNR, MulticastDNS")))'
    profiles::get office network | jq -e --arg id "$UUID" '.connections[$id].discovery==true'
    [ ! -s "$CALLS" ]
}

@test 'a stricter resolver setting cannot hide another protocol that is unknown or more permissive' {
    local record
    record=$(jq -c '.[0] | .llmnr="1"' "$NET")
    APPLIED_LLMNR=1 RESOLVED_LLMNR=no RESOLVED_MDNS=unknown
    connections::_runtime "$UUID" wlan0 "$record" | jq -e '.state=="unknown"'
    RESOLVED_MDNS=resolve
    connections::_runtime "$UUID" wlan0 "$record" | jq -e '.state=="pending" and .reconnect==false and (.summary|contains("MulticastDNS"))'
    RESOLVED_LLMNR=yes RESOLVED_MDNS=no
    connections::_runtime "$UUID" wlan0 "$record" | jq -e '.state=="pending" and .reconnect==false and (.summary|contains("LLMNR"))'
}

@test 'resolver checks use GetLink once per interface and never confuse index 32 with link 2' {
    local record
    record=$(jq -c '.[0]' "$NET")
    printf '2\n' >"$CONNECTIONS_SYS/class/net/wlan0/ifindex"
    RESOLVED_LINK=/org/freedesktop/resolve1/link/_32
    connections::_runtime "$UUID" wlan0 "$record" | jq -e '.state=="verified"'
    printf '32\n' >"$CONNECTIONS_SYS/class/net/wlan0/ifindex"
    RESOLVED_LINK=/org/freedesktop/resolve1/link/_332 RESOLVED_LLMNR=yes
    connections::_runtime "$UUID" wlan0 "$record" | jq -e '.state=="pending" and (.reconnect|not)'
    [[ $(cat "$BATS_TEST_TMPDIR/lookups") == $'2\n32' ]]
}

@test 'failed or invalid resolver lookup stays unknown without reconnecting' {
    FAIL=resolver
    connections::_connection "$UUID" "$UUID:wlan0" | jq -e '.runtime.state=="unknown" and (.runtime.reconnect|not)'
    FAIL='' RESOLVED_LINK=/org/freedesktop/resolve1
    connections::_connection "$UUID" "$UUID:wlan0" | jq -e '.runtime.state=="unknown" and (.runtime.reconnect|not)'
}

@test 'missing active Wi-Fi address policy is identified before querying the resolver' {
    connections::_run() {
        if [[ $* == *GetAppliedConnection* ]]; then
            "$@" | jq 'del(.data[0]["802-11-wireless"]["assigned-mac-address"])'
        else "$@"; fi
    }
    connections::_connection "$UUID" "$UUID:wlan0" | jq -e '.runtime.state=="unknown" and (.runtime.summary|contains("Wi-Fi address"))'
    [ ! -e "$BATS_TEST_TMPDIR/lookups" ]
}

@test 'missing resolver evidence stays unknown and stale applied connection is not verified' {
    RESOLVED_LLMNR=unknown
    run connections::_connection "$UUID" "$UUID:wlan0"
    jq -e '.runtime.state=="unknown"' <<<"$output"
    run connections::_connection "$SECOND" "$SECOND:veth0"
    jq -e '.runtime.state=="unknown"' <<<"$output"
}

@test 'unavailable active inspection never labels saved connections as verified inactive' {
    FAIL=active
    run connections::list
    [ "$status" -eq 0 ]
    jq -e '.incomplete and all(.connections[]; (.active_known|not) and .runtime.state=="unknown" and (.lan_candidate|not))' <<<"$output"
}

@test 'unmanaged connection adjustment affects only selected connection and saves baseline' {
    connections::set "$UUID" autoconnect false >/dev/null
    jq -e '.[0].autoconnect=="no" and .[1].autoconnect=="yes"' "$NET"
    [ "$(profiles::active network)" = unmanaged ]
    baseline=$(profile_controls::_read network)
    jq -e '.before.connections[0].autoconnect=="yes" and .observed.connections[0].autoconnect=="no"' <<<"$baseline"
    run ! grep -q '^reconnect ' "$CALLS"
}

managed_network() {
    profile_controls::apply network "$1"
    profiles::_result network applied 'Network profile applied.' "$1"
    : >"$CALLS"
}

@test 'an unrelated save never clears changed or missing shared privacy defaults' {
    local file="$PROFILE_ETC/NetworkManager/conf.d/90-octoshield.conf" change
    jq '.[1].interface=""' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    for change in disabled missing permissions; do
        managed_network office
        profile_controls::verify network | jq -e '.state=="active"'
        case "$change" in
            disabled) sed -i 's/wifi.scan-rand-mac-address=yes/wifi.scan-rand-mac-address=no/' "$file" ;;
            missing) rm "$file" ;;
            permissions) chmod 0664 "$file" ;;
        esac
        local changed
        changed=$(profile_controls::_network_config)
        profile_controls::verify network | jq -e '.state=="partial"'
        connections::list | jq -e 'any(.findings[]; .field=="shared" and .external and .mismatch)'
        connections::reconcile
        profile_controls::verify network | jq -e '.state=="partial"'
        connections::set "$SECOND" autoconnect false
        [ "$(profile_controls::_network_config)" = "$changed" ]
        jq -e '.results.network.status=="pending"' "$CORE_STATE/profiles/state.json"
        profile_controls::verify network | jq -e '.state=="partial"'
        connections::list | jq -e 'any(.findings[]; .field=="shared" and .mismatch and (.external|not))'
        run ! grep -q '^reconnect ' "$CALLS"
    done
    managed_network office
    profile_controls::verify network | jq -e '.state=="active"'
    connections::list | jq -e '.findings==[]'
}

@test 'reviewing a change that matches the profile preserves inheritance and needs no application' {
    managed_network office
    profiles::_save "$(profiles::state | jq '.profiles.office.network.discovery=true')"
    jq 'map(.mdns="2"|.llmnr="2")|.[1].interface=""' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    connections::list | jq -e 'all(.connections[]; .review==false) and (.findings|length)==2 and all(.findings[];.recorded=="Off" and .saved=="On" and .expected==.saved)'
    connections::reconcile
    connections::list | jq -e '.findings==[]'
    profiles::state | jq -e '.profiles.office.network.connections==null and .results.network.status=="applied"'
    run ! grep -qE '^(nmcli|reconnect) ' "$CALLS"
}

@test 'managed override survives profile apply without being reported as external drift' {
    managed_network home
    connections::set "$UUID" autoconnect false >/dev/null
    jq -e --arg uuid "$UUID" '.profiles.home.network.connections[$uuid].autoconnect==false and .results.network.status=="applied"' "$CORE_STATE/profiles/state.json"
    profile_controls::conflict network
    profile_controls::apply network home
    jq -e '.[0].autoconnect=="no" and .[1].autoconnect=="yes"' "$NET"
}

@test 'explicit discovery false overrides enabled profile default' {
    document=$(profiles::_read)
    profiles::_save "$(jq --arg uuid "$UUID" '.profiles.home.network.discovery=true|.profiles.home.network.connections[$uuid]={discovery:false}' <<<"$document")"
    profile_controls::apply network home
    jq -e '.[0].llmnr=="0" and .[0].mdns=="0" and .[1].llmnr=="2" and .[1].mdns=="2"' "$NET"
}

@test 'cancelled connection review changes neither native settings nor profile state' {
    APPROVE=no
    before=$(cat "$NET")
    run connections::set "$UUID" discovery true
    [ "$status" -ne 0 ]
    [ "$(cat "$NET")" = "$before" ]
    [ ! -e "$CORE_STATE/profiles/state.json" ]
    [ ! -s "$CALLS" ]
}

@test 'failed native changes remain failed and never reconnect automatically' {
    document=$(profiles::_read)
    profiles::_save "$(jq '.active.network="home"' <<<"$document")"
    FAIL=modify
    run connections::set "$UUID" discovery true
    [ "$status" -ne 0 ]
    jq -e '.results.network.status=="failed" and .profiles.home.network.connections==null' "$CORE_STATE/profiles/state.json"
    run ! grep -q '^reconnect ' "$CALLS"
}

@test 'a successful native exit without the requested setting is not reported as verified' {
    FAIL=ignored
    run connections::set "$UUID" autoconnect false
    [ "$status" -ne 0 ]
    [[ $output == *'did not verify'* ]]
    jq -e '.[0].autoconnect=="yes"' "$NET"
}

@test 'a selected connection edit does not activate unrelated pending profile settings' {
    managed_network home
    profiles::_save "$(profiles::_read | jq '.profiles.home.network.discovery=true')"
    connections::set "$UUID" autoconnect false >/dev/null
    jq -e '.results.network.status=="pending"' "$CORE_STATE/profiles/state.json"
    jq -e 'all(.[];.mdns=="0" and .llmnr=="0")' "$NET"
}

@test 'native changes during review invalidate the operation before saving overrides' {
    core::confirm() {
        local temporary="$NET.tmp"
        jq '.[0].autoconnect="no"' "$NET" >"$temporary" && mv "$temporary" "$NET"
    }
    run connections::set "$UUID" discovery true
    [ "$status" -ne 0 ]
    [[ $output == *'changed during review'* ]]
    [ ! -e "$CORE_STATE/profiles/state.json" ]
    [ ! -s "$CALLS" ]
}

@test 'connection reconnect requires its own confirmation and checks observed activation' {
    APPROVE=no
    run connections::dispatch reconnect "$UUID"
    [ "$status" -ne 0 ]
    [ ! -s "$CALLS" ]
    APPROVE=yes
    connections::dispatch reconnect "$UUID" >/dev/null
    grep -q '^reconnect --wait 30 connection up uuid ' "$CALLS"
}

@test 'network override schema rejects arbitrary properties and invalid UUIDs' {
    document=$(profiles::_defaults)
    profiles::_validate_document <<<"$(jq --arg uuid "$UUID" '.profiles.home.network.connections[$uuid]={autoconnect:false,mac:"stable",discovery:true}' <<<"$document")"
    run ! profiles::_validate_document <<<"$(jq '.profiles.home.network.connections.bad={autoconnect:false}' <<<"$document")"
    run ! profiles::_validate_document <<<"$(jq --arg uuid "$UUID" '.profiles.home.network.connections[$uuid]={password:"no"}' <<<"$document")"
}

@test 'changed connection identity or secret source invalidates reconnect review' {
    core::confirm() { printf '\n# credentials changed\n' >>"$PROFILE_ETC/NetworkManager/system-connections/office.nmconnection"; }
    run connections::dispatch reconnect "$UUID"
    [ "$status" -ne 0 ]
    [[ $output == *'changed during review'* ]]
    run ! grep -q '^reconnect ' "$CALLS"
}

@test 'connection inventories retain a complete bounded subset instead of broken JSON' {
    connections::_run() { for index in {1..128}; do printf '%08d-1111-1111-1111-111111111111\n' "$index"; done; }
    connections::_active() { :; }
    connections::_connection() { jq -cn --arg uuid "$1" --arg large "$(printf '%1000s' '')" '{uuid:$uuid,name:$large}'; }
    run connections::list
    [ "$status" -eq 0 ]
    jq -e '.incomplete and (.connections|length)>0 and (.connections|length)<128 and (tojson|tojson|utf8bytelength)<42000' <<<"$output"
}

@test 'unrelated native changes do not block a selected setting or become accepted implicitly' {
    connections::set "$UUID" autoconnect false >/dev/null
    jq '.[1].mdns="2"' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    connections::set "$UUID" autoconnect true >/dev/null
    jq -e '.[0].autoconnect=="yes" and .[1].mdns=="2"' "$NET"
    run profile_controls::conflict network
    [ "$status" -ne 0 ]
    [[ $output == *'connections reconcile'* ]]
    run ! grep -q '^reconnect ' "$CALLS"
}

@test 'a selected externally edited field is reviewed and saved without global reconciliation' {
    connections::set "$UUID" autoconnect false >/dev/null
    jq '.[0].autoconnect="yes"' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    connections::set "$UUID" autoconnect false >/dev/null
    jq -e '.[0].autoconnect=="no"' "$NET"
    profile_controls::conflict network
}

@test 'failed restore preflight preserves the conflict and baseline on every attempt' {
    connections::set "$UUID" autoconnect false >/dev/null
    jq '.[1].mdns="2"' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    baseline=$(profile_controls::_read network)
    for _attempt in 1 2; do
        run profile_controls::restore network
        [ "$status" -ne 0 ]
        [ "$(profile_controls::_read network)" = "$baseline" ]
        run profile_controls::conflict network
        [ "$status" -ne 0 ]
    done
}

@test 'public restore recovers standalone connection edits without an active profile' {
    connections::set "$UUID" autoconnect false >/dev/null
    profiles::restore network
    jq -e '.[0].autoconnect=="yes"' "$NET"
    [ ! -e "$CORE_STATE/profiles/controls/network.json" ]
}

@test 'reconciliation requires consent retains baseline and writes no native settings' {
    connections::set "$UUID" autoconnect false >/dev/null
    original=$(profile_controls::_read network | jq -c .before)
    jq '.[1].mdns="2"' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    baseline=$(profile_controls::_read network)
    APPROVE=no
    run connections::reconcile
    [ "$status" -ne 0 ]
    [ "$(profile_controls::_read network)" = "$baseline" ]
    APPROVE=yes
    : >"$CALLS"
    connections::reconcile
    [ "$(profile_controls::_read network | jq -c .before)" = "$original" ]
    run ! grep -q '^nmcli ' "$CALLS"
    profile_controls::conflict network
}

@test 'reconciliation refuses changes made during review' {
    connections::set "$UUID" autoconnect false >/dev/null
    jq '.[1].mdns="2"' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    baseline=$(profile_controls::_read network)
    core::confirm() { jq '.[1].llmnr="2"' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"; }
    run connections::reconcile
    [ "$status" -ne 0 ]
    [ "$(profile_controls::_read network)" = "$baseline" ]
}

@test 'restoration retains newly added connections and does not recreate deleted ones' {
    connections::set "$UUID" autoconnect false >/dev/null
    jq --arg second "$SECOND" 'map(select(.uuid!=$second)) + [{uuid:"33333333-3333-3333-3333-333333333333",type:"802-3-ethernet",autoconnect:"yes",llmnr:"2",mdns:"2",mac:""}]' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    connections::reconcile
    profiles::restore network
    jq -e 'length==2 and .[0].autoconnect=="yes" and .[1].mdns=="2"' "$NET"
}

@test 'new selected connection acquires a baseline without accepting other external changes' {
    connections::set "$UUID" autoconnect false >/dev/null
    third=33333333-3333-3333-3333-333333333333
    jq --arg third "$third" '. + [{uuid:$third,name:"New cable",type:"802-3-ethernet",interface:"",autoconnect:"yes",llmnr:"0",mdns:"0",mac:""}]' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    connections::set "$third" autoconnect false >/dev/null
    profile_controls::conflict network
    profiles::restore network
    jq -e 'all(.[];.autoconnect=="yes")' "$NET"
}

@test 'declining the final network preview preserves the last result and native state' {
    connections::set "$UUID" autoconnect false >/dev/null
    local saved baseline current
    saved=$(profiles::state)
    baseline=$(profile_controls::_read network)
    current=$(cat "$NET")
    : >"$CALLS"
    core::confirm() { [[ $* != 'Restore these saved NetworkManager settings?' ]]; }
    run profiles::restore network
    [ "$status" -eq 3 ]
    [ "$(profiles::state)" = "$saved" ]
    [ "$(profile_controls::_read network)" = "$baseline" ]
    [ "$(cat "$NET")" = "$current" ]
    [ ! -s "$CALLS" ]
}

@test 'network restore rechecks the reviewed baseline before writing' {
    connections::set "$UUID" autoconnect false >/dev/null
    local current
    current=$(cat "$NET")
    : >"$CALLS"
    core::confirm() {
        if [[ $* == 'Restore these saved NetworkManager settings?' ]]; then
            local file="$CORE_STATE/profiles/controls/network.json"
            jq '.before.connections[0].autoconnect="no"' "$file" >"$file.tmp" && cat "$file.tmp" >"$file"
        fi
    }
    run profiles::restore network
    [ "$status" -ne 0 ]
    [ "$(cat "$NET")" = "$current" ]
    [ -e "$CORE_STATE/profiles/controls/network.json" ]
    run ! grep -q '^nmcli ' "$CALLS"
}

privacy_fixture() {
    managed_network office
    jq '.[1].interface="" | .[1].name="Offline cable"' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    connections::set "$SECOND" autoconnect false
    jq '.[1].autoconnect="yes"' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
}

@test 'offline autoconnect drift remains actionable when active resolver evidence is unavailable' {
    privacy_fixture
    RESOLVED_LLMNR=unknown
    local details token
    details=$(connections::list)
    jq -e --arg id "$SECOND" '.profile=="office" and .connections[0].runtime.state=="unknown"
        and .connections[0].runtime.llmnr=="0" and (.connections[0].runtime.reconnect|not)
        and .connections[1].expected.autoconnect=="no" and .connections[1].active==false and .connections[1].review
        and any(.findings[]; .uuid==$id and .field=="autoconnect" and .expected=="Off" and .saved=="On")' <<<"$details"
    token=$(jq -er '.connections[1].token' <<<"$details")
    : >"$CALLS"
    connections::dispatch save "$SECOND" "$token" true keep keep
    jq -e --arg id "$SECOND" '.profiles.office.network.connections[$id].autoconnect==true' "$CORE_STATE/profiles/state.json"
    connections::list | jq -e '.findings==[] and .connections[0].runtime.state=="unknown"'
    run ! grep -qE '^(nmcli|reconnect) ' "$CALLS"
    profile_controls::conflict network
}

@test 'one review changes two fields and restores only the selected difference' {
    privacy_fixture
    jq '.[0].mdns="2"' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    local token
    token=$(connections::list | jq -er '.connections[1].token')
    core::confirm() { printf 'confirm\n' >>"$CALLS"; }
    : >"$CALLS"
    connections::dispatch save "$SECOND" "$token" false true keep
    [ "$(grep -c '^confirm' "$CALLS")" -eq 1 ]
    [ "$(grep -c '^nmcli ' "$CALLS")" -eq 1 ]
    jq -e '.[1].autoconnect=="no" and .[1].mdns=="2" and .[1].llmnr=="2" and .[0].mdns=="2" and .[0].llmnr=="0"' "$NET"
    connections::list | jq -e --arg id "$UUID" '(.findings|length)==1 and .findings[0].uuid==$id and .findings[0].field=="discovery"'
    run ! profile_controls::conflict network
    run ! grep -q '^reconnect ' "$CALLS"
}

@test 'inventory changes stay quiet while shared changes remain private and actionable' {
    connections::set "$UUID" autoconnect false
    jq '.[1].uuid="33333333-3333-3333-3333-333333333333"' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    mkdir -p "$PROFILE_ETC/NetworkManager/conf.d"
    printf 'PRIVATE_CONTENT\n' >"$PROFILE_ETC/NetworkManager/conf.d/90-octoshield.conf"
    run connections::list
    [ "$status" -eq 0 ]
    jq -e '(.findings|length)==1 and .findings[0].field=="shared" and .findings[0].external' <<<"$output"
    [[ $output != *PRIVATE_CONTENT* ]]
}

@test 'an unrelated interface change does not invalidate the reviewed connection' {
    local token
    token=$(connections::list | jq -er '.connections[0].token')
    core::confirm() { jq '.[1].interface=""' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"; }
    connections::dispatch save "$UUID" "$token" false keep keep
    jq -e '.[0].autoconnect=="no" and .[1].interface==""' "$NET"
}

@test 'identity and active connection are checked before and after a batch review' {
    local token
    token=$(connections::list | jq -er '.connections[0].token')
    run ! connections::dispatch save "$SECOND" "$token" false keep keep
    run ! connections::validate save "$UUID" "$token" keep keep keep
    run ! connections::validate save "$UUID" "$token" no true stable
    run ! connections::validate save "$UUID" "$token" true false 'stable;id'
    run ! connections::validate save "$UUID" bad true false keep
    core::confirm() { jq '.[0].interface=""' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"; }
    run connections::dispatch save "$UUID" "$token" false true keep
    [ "$status" -ne 0 ]
    [[ $output == *'changed during review'* ]]
    [ ! -s "$CALLS" ]
    run ! connections::dispatch save "$UUID" "$token" false true keep
    [ ! -s "$CALLS" ]
}

@test 'reconnect only activates a verified pending change and connect requires an offline entry' {
    local token
    token=$(connections::list | jq -er '.connections[0].token')
    run ! connections::dispatch connect "$UUID" "$token"
    run ! connections::dispatch reconnect "$UUID" "$token"
    APPLIED_LLMNR=2
    token=$(connections::list | jq -er '.connections[0]|select(.runtime.reconnect==true)|.token')
    connections::dispatch reconnect "$UUID" "$token"
    grep -q 'ifname wlan0' "$CALLS"
    jq '.[0].interface=""' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    token=$(connections::list | jq -er --arg id "$UUID" '.connections[]|select(.uuid==$id and .active==false)|.token')
    run ! connections::dispatch reconnect "$UUID" "$token"
    ACTIVATE=yes connections::dispatch connect "$UUID" "$token"
    jq -e '.[0].interface=="wlan0"' "$NET"
}

@test 'stale profile and removed targets cannot retarget a reviewed edit' {
    local token document
    token=$(connections::list | jq -er '.connections[0].token')
    document=$(profiles::_read)
    profiles::_save "$(jq '.active.network="office"' <<<"$document")"
    run ! connections::dispatch save "$UUID" "$token" false keep keep
    token=$(connections::list | jq -er '.connections[0].token')
    core::confirm() { jq 'del(.[0])' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"; }
    run ! connections::dispatch save "$UUID" "$token" false keep keep
    run ! connections::dispatch save "$UUID" "$token" false keep keep
    [ ! -s "$CALLS" ]
    jq -e --arg id "$SECOND" 'length==1 and .[0].uuid==$id and .[0].autoconnect=="yes"' "$NET"
}

@test 'mixed and inherited discovery are preserved by unrelated Wi-Fi address edits' {
    local token
    jq '.[0].llmnr="-1" | .[0].mdns="0"' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    token=$(connections::list | jq -er '.connections[0]|select(.runtime.state=="unknown" and (.runtime.reconnect|not))|.token')
    connections::dispatch save "$UUID" "$token" keep keep permanent
    jq -e '.[0].llmnr=="-1" and .[0].mdns=="0" and .[0].mac=="permanent"' "$NET"
    run ! grep -qE '^nmcli .*connection\.(llmnr|mdns)' "$CALLS"
    token=$(connections::list | jq -er '.connections[1].token')
    run ! connections::dispatch save "$SECOND" "$token" keep keep permanent
    run ! grep -q '^reconnect ' "$CALLS"
}

@test 'a failed restore leaves the original external difference outstanding' {
    privacy_fixture
    local token
    token=$(connections::list | jq -er '.connections[1].token')
    FAIL=ignored
    run ! connections::dispatch save "$SECOND" "$token" false keep keep
    run ! profile_controls::conflict network
    connections::list | jq -e --arg id "$SECOND" 'any(.findings[]; .uuid==$id and .field=="autoconnect" and .expected=="Off" and .saved=="On")'
}

@test 'acknowledging a managed difference does not save a new preference' {
    privacy_fixture
    local token
    token=$(connections::list | jq -er '.connections[1].token')
    connections::reconcile
    profile_controls::conflict network
    run ! connections::dispatch save "$SECOND" "$token" true keep keep
    connections::list | jq -e --arg id "$SECOND" 'any(.findings[]; .uuid==$id and .field=="autoconnect" and .expected=="Off" and .saved=="On" and .recorded=="On")'
    jq -e --arg id "$SECOND" '.profiles.office.network.connections[$id].autoconnect==false' "$CORE_STATE/profiles/state.json"
}

discovery_fixture() {
    managed_network office
    jq '.[1].interface="" | .[1].mdns="2" | .[1].llmnr="2"' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    DISCOVERY_TOKEN=$(connections::list | jq -er '.connections[1].token')
    : >"$CALLS"
}

@test 'Restore repairs Ubuntu and keeps inheritance after a profile default changes' {
    discovery_fixture
    connections::dispatch save "$SECOND" "$DISCOVERY_TOKEN" keep restore keep
    jq -e '.[1].mdns=="0" and .[1].llmnr=="0"' "$NET"
    connections::list | jq -e '.findings==[] and .connections[1].expected.mdns=="0"'
    document=$(profiles::_read)
    jq -e '.profiles.office.network.connections==null' <<<"$document"
    profiles::_save "$(jq '.profiles.office.network.discovery=true' <<<"$document")"
    profile_controls::apply network office
    jq -e '.[1].mdns=="2" and .[1].llmnr=="2"' "$NET"
    run ! grep -q '^reconnect ' "$CALLS"
}

@test 'Keep accepts only the reviewed value without a native rewrite and pins it on reapply' {
    discovery_fixture
    connections::dispatch save "$SECOND" "$DISCOVERY_TOKEN" keep accept keep
    run ! grep -qE '^(nmcli|reconnect) ' "$CALLS"
    profiles::get office network | jq -e --arg id "$SECOND" '.discovery==false and .connections[$id]=={discovery:true}'
    connections::list | jq -e '.findings==[] and .connections[1].expected.llmnr=="2"'
    profile_controls::apply network office
    jq -e '.[0].mdns=="0" and .[1].mdns=="2" and .[1].llmnr=="2"' "$NET"
    profile_controls::_read network | jq -e '.before.connections[1].mdns=="0"'
}

@test 'failed native writes and ignored changes never create new exceptions' {
    discovery_fixture
    for FAIL in modify ignored; do
        run ! connections::dispatch save "$SECOND" "$DISCOVERY_TOKEN" false restore keep
        profiles::get office network | jq -e '.connections==null'
        connections::list | jq -e '.findings[0].field=="discovery" and .findings[0].saved=="On"'
    done
    run ! grep -q '^reconnect ' "$CALLS"
}

@test 'Restore respects an explicit override and refuses a stale profile decision' {
    discovery_fixture
    document=$(profiles::_read)
    profiles::_save "$(jq --arg id "$SECOND" '.profiles.office.network.discovery=true | .profiles.office.network.connections[$id]={discovery:false}' <<<"$document")"
    run ! connections::dispatch save "$SECOND" "$DISCOVERY_TOKEN" keep restore keep
    run ! connections::dispatch save "$SECOND" "$DISCOVERY_TOKEN" keep accept keep
    [ ! -s "$CALLS" ]
    local token
    token=$(connections::list | jq -er '.connections[1].token')
    connections::dispatch save "$SECOND" "$token" keep restore keep
    profiles::get office network | jq -e --arg id "$SECOND" '.discovery and .connections[$id]=={discovery:false}'
    jq -e '.[1].mdns=="0" and .[1].llmnr=="0"' "$NET"
}

@test 'resolving a difference rechecks the displayed target after consent and preserves mixed values' {
    discovery_fixture
    # Even if the supporting fingerprint remains unchanged, re-read the
    # selected value rather than hashing a stale, pre-consent connection.
    connections::_review_fingerprint() { printf 'unchanged\n'; }
    core::confirm() { jq '.[1].mdns="0"' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"; }
    run ! connections::dispatch save "$SECOND" "$DISCOVERY_TOKEN" keep restore keep
    [ ! -s "$CALLS" ]
    local token
    token=$(connections::list | jq -er '.connections[1].token')
    run ! connections::dispatch save "$SECOND" "$token" keep accept keep
    [ ! -s "$CALLS" ]
    profiles::get office network | jq -e '.connections==null'
    jq -e '.[1].mdns=="0" and .[1].llmnr=="2"' "$NET"
}

@test 'bounded pages expose the last offline drift without false removals or skipped UUIDs' {
    connections::_run() { for index in {100..1}; do printf '%08d-1111-1111-1111-111111111111\n' "$index"; done; }
    connections::_active() { :; }
    connections::_baseline() {
        jq -cn '{before:{connections:[range(1;101)|{uuid:(("00000000"+tostring)[-8:]+"-1111-1111-1111-111111111111"),
            type:"ethernet",autoconnect:"yes",llmnr:"0",mdns:"0",mac:""}]}}'
    }
    profile_controls::_network_config() { printf 'null\n'; }
    connections::_connection() {
        jq -cn --arg uuid "$1" --arg name "$(printf '%500s' '')" '{uuid:$uuid,name:$name,type:"ethernet",active:false,
            autoconnect:"yes",llmnr:"0",mdns:(if $uuid|startswith("00000100") then "2" else "0" end),mac:""}'
    }
    run ! connections::dispatch list bad
    run ! connections::dispatch list "$UUID" "$SECOND"
    local page cursor='' total=0
    while :; do
        page=$(connections::dispatch list ${cursor:+"$cursor"})
        jq -e --arg cursor "$cursor" '.cursor==$cursor and (tojson|tojson|utf8bytelength)<62000
            and ($cursor=="" or .connections[0].uuid==$cursor)' <<<"$page"
        total=$((total + $(jq '.connections|length' <<<"$page")))
        [ "$total" -le 100 ]
        cursor=$(jq -r .next_cursor <<<"$page")
        [[ -n $cursor ]] || break
        jq -e '.incomplete and .findings==[]' <<<"$page"
    done
    [ "$total" -eq 100 ]
    jq -e '.cursor!="" and (.incomplete|not) and (.findings|length)==1 and .findings[0].field=="discovery"
        and (.connections[-1].uuid==.findings[0].uuid) and (.connections[-1].token|length)==64' <<<"$page"
}

@test 'Office leaves new Wi-Fi automatic connection to Ubuntu until explicitly restricted' {
    jq '.[1].interface=""' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    managed_network office
    local id=33333333-3333-3333-3333-333333333333 token
    jq --arg id "$id" '. + [.[0]+{uuid:$id,interface:"",name:"New Wi-Fi"}]' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    connections::list | jq -e '.findings==[] and (.connections[2].expected|has("autoconnect")|not)'
    profile_controls::verify network | jq -e '.state=="active"'
    profile_controls::apply network office
    run ! grep -q '^nmcli ' "$CALLS"
    profiles::_save "$(profiles::state | jq '.profiles.office.network.autoconnect=false')"
    token=$(connections::list | jq -er --arg id "$id" '.connections[]|select(.uuid==$id and .review and .expected.autoconnect=="no")|.token')
    connections::dispatch save "$id" "$token" restore keep keep
    connections::list | jq -e --arg id "$id" 'all(.findings[]; .uuid!=$id)'
    jq -e '.[2].autoconnect=="no" and .[0].autoconnect=="yes"' "$NET"
}

@test 'one network edit and one application never back up unrelated credentials' {
    connections::set "$SECOND" autoconnect false
    run ! grep -q 'NetworkManager/system-connections' "$CALLS"
    profile_controls::apply network office
    run ! grep -q 'NetworkManager/system-connections' "$CALLS"
    run ! grep -q 'DO-NOT-EXPOSE' "$CORE_STATE/profiles/controls/network.json"
}

@test 'Ubuntu changes to unrestricted fields and harmless default comments stay quiet' {
    jq '.[1].interface=""' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    managed_network office
    local file="$PROFILE_ETC/NetworkManager/conf.d/90-octoshield.conf"
    printf '# Keep my comment\n' >>"$file"
    jq 'del(.[1]) | .[0].autoconnect="no" | .[0].name="Renamed Wi-Fi"' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    profile_controls::verify network | jq -e '.state=="active"'
    connections::list | jq -e '.findings==[]'
    profile_controls::apply network office
    grep -qx '# Keep my comment' "$file"
    run ! grep -qE '^(nmcli|reload|reconnect) ' "$CALLS"
    jq -e 'length==1 and .[0].autoconnect=="no"' "$NET"
}

@test 'a broad restriction captures a newly affected connection before changing it' {
    managed_network office
    local id=33333333-3333-3333-3333-333333333333
    jq --arg id "$id" '. + [.[0]+{uuid:$id,interface:"",name:"New Wi-Fi"}]' "$NET" >"$NET.tmp" && mv "$NET.tmp" "$NET"
    managed_network conference
    jq -e '.[2].autoconnect=="no"' "$NET"
    profile_controls::apply network office
    jq -e '.[2].autoconnect=="yes"' "$NET"
    grep -qx "nmcli connection modify uuid $id connection.autoconnect yes" "$CALLS"
}

#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Native adapters retain a first-adoption baseline and refuse to overwrite drift.
PROFILE_ETC=/etc
PROFILE_SHARE=/usr/share/ufw

profile_controls::_directory() { printf '%s/profiles/controls\n' "$CORE_STATE"; }
profile_controls::_read() {
    local directory file
    directory=$(profile_controls::_directory) || return 1
    file="$directory/$1.json"
    profiles::_secure_file "$directory" directory && profiles::_secure_file "$file" || return 1
    jq -ce '.schema==1 and (.before|type=="object") and (.expected|type=="string") and (.desired|type=="string")' "$file" >/dev/null || return 1
    cat -- "$file"
}
profile_controls::_write() {
    local control=$1 document=$2 directory temporary
    directory=$(profile_controls::_directory) || return 1
    [[ ! -L $directory && ! -L $directory/$control.json ]] || return 1
    install -d -o root -g root -m 0700 "$CORE_STATE/profiles" "$directory" || return 1
    temporary=$(mktemp "$directory/.control.XXXXXX") || return 1
    if ! printf '%s\n' "$document" >"$temporary" || ! chmod 0600 "$temporary" || ! chown root:root "$temporary" || ! mv -fT "$temporary" "$directory/$control.json"; then
        rm -f -- "$temporary"
        return 1
    fi
}
profile_controls::_hash() { sha256sum | cut -d ' ' -f1; }
profile_controls::_tree_hash() (
    set -o pipefail
    local path file logical metadata digest index
    local -a sources=("${1:-$PROFILE_ETC/ufw}" "${2:-$PROFILE_ETC/default/ufw}")
    local -a targets=("$PROFILE_ETC/ufw" "$PROFILE_ETC/default/ufw")
    for index in 0 1; do
        path=${sources[index]}
        logical=${targets[index]}
        [[ ! -L $path ]] || return 1
        [[ -e $path ]] || {
            printf 'absent:%s\n' "$logical"
            continue
        }
        metadata=$(stat -c '%u:%g:%a:%F' -- "$path") || return 1
        printf '%s:%s\n' "$logical" "$metadata"
        if [[ -d $path ]]; then
            [[ -z $(find "$path" -type l -print -quit) ]] || return 1
            find "$path" -type f -print0 | sort -z | while IFS= read -r -d '' file; do
                metadata=$(stat -c '%u:%g:%a:%F' -- "$file") || return 1
                digest=$(sha256sum -- "$file") || return 1
                printf '%s:%s\n%s  %s\n' "$logical${file#"$path"}" "$metadata" "${digest%% *}" "$logical${file#"$path"}"
            done || return 1
        else
            digest=$(sha256sum -- "$path") || return 1
            printf '%s  %s\n' "${digest%% *}" "$logical"
        fi
    done | profile_controls::_hash
)
profile_controls::_firewall_snapshot() {
    local config status ipv4 ipv6
    config=$(profile_controls::_tree_hash) || return 1
    status=$(LC_ALL=C ufw status verbose) || return 1
    # Strip packet counters: traffic must not look like a policy modification.
    ipv4=$(iptables-save | awk '/^:(INPUT|FORWARD|OUTPUT) / || /^:ufw/ || /^-A ufw/ || /^-A (INPUT|FORWARD|OUTPUT) / {gsub(/\[[0-9]+:[0-9]+\]/,"[counter]");print}') || return 1
    ipv6=$(ip6tables-save | awk '/^:(INPUT|FORWARD|OUTPUT) / || /^:ufw/ || /^-A ufw/ || /^-A (INPUT|FORWARD|OUTPUT) / {gsub(/\[[0-9]+:[0-9]+\]/,"[counter]");print}') || return 1
    jq -cn --arg config "$config" --arg status "$status" --arg ipv4 "$ipv4" --arg ipv6 "$ipv6" '{config:$config,status:$status,ipv4:$ipv4,ipv6:$ipv6}'
}

# Targeted host edits leave Docker's jumps alone. Full replacement and
# recovery still compare the complete observation in conflict().
profile_controls::_host_matches() {
    local saved=$1 current=$2 expected old
    expected=$(jq -er .expected <<<"$saved") || return 1
    [[ $(profile_controls::_hash <<<"$current") != "$expected" ]] || return 0
    old=$(jq -ce '.observed' <<<"$saved") || return 1
    [[ $(profile_controls::_hash <<<"$old") == "$expected" ]] || return 1
    jq -es 'def host: (.ipv4,.ipv6) |= (split("\n") | map(select(test("^-A FORWARD -j DOCKER(-[A-Z0-9-]+)?$")|not)) | join("\n"));
        (.[0]|host)==(.[1]|host)' <<<"$old $current" >/dev/null 2>&1
}

profile_controls::_firewall_trusted_tree() (
    set -o pipefail
    local directory=$1 path count=0
    core::safe_directory "$directory" || return 1
    find "$directory" -print0 | while IFS= read -r -d '' path; do
        # Retained tree names are data, but must be representable by the legacy
        # path-based fingerprint without newline or checksum escaping ambiguity.
        [[ $path != *[[:cntrl:]\\]* ]] || return 1
        count=$((count + 1))
        ((count <= 4096)) || return 1
        if [[ -d $path ]]; then
            core::safe_directory "$path" || return 1
        else core::safe_file "$path" 1048576 || return 1; fi
    done
)

# Availability means a trustworthy, complete original, not merely a directory
# with the expected name. The old fingerprint uses live absolute paths, so hash
# the retained copy under those same logical names without touching /etc.
profile_controls::firewall_baseline_available() {
    local directory saved baseline fingerprint
    directory=$(profile_controls::_directory) || return 1
    baseline="$directory/firewall-baseline"
    profiles::_secure_file "$CORE_STATE" directory && profiles::_secure_file "$CORE_STATE/profiles" directory &&
        profiles::_secure_file "$directory" directory && profiles::_secure_file "$baseline" directory || return 1
    core::safe_file "$directory/firewall.json" 1048576 || return 1
    saved=$(profile_controls::_read firewall) || return 1
    jq -se 'length==1 and (.[0] | .schema==1 and
      (.expected|type=="string" and test("^[a-f0-9]{64}$")) and
      (.desired|type=="string" and (.=="" or test("^[a-f0-9]{64}$"))) and
      (.before|type=="object" and (.config|type=="string" and test("^[a-f0-9]{64}$")) and
        (.status|type=="string" and length<=262144 and (test("^Status: active(\\n|$)") or .=="Status: inactive")) and
        (.ipv4|type=="string" and length<=4194304) and (.ipv6|type=="string" and length<=4194304)))' <<<"$saved" >/dev/null || return 1
    profile_controls::_firewall_trusted_tree "$baseline/ufw" && core::safe_file "$baseline/default-ufw" 1048576 || return 1
    fingerprint=$(profile_controls::_tree_hash "$baseline/ufw" "$baseline/default-ufw") || return 1
    [[ $fingerprint == "$(jq -r .before.config <<<"$saved")" ]]
}

profile_controls::_firewall_paths_safe() {
    core::safe_directory "$PROFILE_ETC" && core::safe_directory "$PROFILE_ETC/default" &&
        core::safe_file "$PROFILE_ETC/default/ufw" 1048576 && profile_controls::_firewall_trusted_tree "$PROFILE_ETC/ufw"
}

profile_controls::firewall_reconcile_safe() {
    local observed ipv4 ipv6
    if ! profile_controls::_firewall_paths_safe; then
        core::die 'UFW configuration paths, ownership or permissions are unsafe. Reconciliation was refused.'
        return 1
    fi
    profile_controls::_verified_ufw_hooks recognized || return 1
    if ! observed=$(LC_ALL=C ufw status verbose) || ! ipv4=$(LC_ALL=C iptables-save) || ! ipv6=$(LC_ALL=C ip6tables-save); then
        core::die 'The current UFW status and both address families must be readable before reconciliation.'
        return 1
    fi
    if [[ $observed == 'Status: inactive' ]]; then
        profile_firewall::_inactive 4 "$ipv4" >/dev/null && profile_firewall::_inactive 6 "$ipv6" >/dev/null
        return
    fi
    [[ $observed == 'Status: active'$'\n'* ]] || {
        core::die 'UFW returned an unrecognized active state.'
        return 1
    }
    profile_firewall::_native 4 "$ipv4" 0 reconcile >/dev/null && profile_firewall::_native 6 "$ipv6" 0 reconcile >/dev/null
}
# The managed file is independent of per-connection overrides. Acknowledging
# an external edit updates the observation, never these defaults.
PROFILE_NETWORK_MODE=644
PROFILE_NETWORK_DEFAULTS='# Managed by OctoShield profiles. Individual profiles take precedence.
[device]
wifi.scan-rand-mac-address=yes
wifi.iwd.autoconnect=false
[connection]
wifi.cloned-mac-address=stable
connection.llmnr=0
connection.mdns=0'
profile_controls::_network_config() {
    local file=$PROFILE_ETC/NetworkManager/conf.d/90-octoshield.conf content mode
    if [[ ! -e $file && ! -L $file ]]; then
        printf '%s\n' '{"exists":false,"content":"","mode":"644"}'
        return
    fi
    core::safe_file "$file" 65536 0 || return 1
    content=$(cat "$file") || return 1
    mode=$(stat -c %a "$file") || return 1
    jq -cn --arg content "$content" --arg mode "$mode" '{exists:true,content:$content,mode:$mode}'
}
profile_controls::_network_snapshot() {
    local listing uuid type object config result=''
    local CONNECTIONS_DEADLINE=${CONNECTIONS_DEADLINE:-0}
    ((CONNECTIONS_DEADLINE > 0)) || CONNECTIONS_DEADLINE=$((SECONDS + 30))
    listing=$(connections::_run nmcli --terse --fields UUID,TYPE connection show) || return 1
    while IFS=: read -r uuid type; do
        [[ -n $uuid ]] || continue
        office::valid_uuid "$uuid" || return 1
        case "$type" in wifi | 802-11-wireless | ethernet | 802-3-ethernet) ;; *) continue ;; esac
        object=$(connections::_settings "$uuid" "$type") || return 1
        result+="$object"$'\n'
    done <<<"$listing"
    config=$(profile_controls::_network_config) || return 1
    jq -sc --argjson config "$config" '{connections:sort_by(.uuid),config:$config}' <<<"$result"
}
# Keep the snapshot order stable. The first unit is required when enabling a
# group. Other installed units are activation partners, except for nmbd.
PROFILE_SERVICE_GROUPS='{
    "ssh":["ssh.service","ssh.socket"],
    "discovery":["avahi-daemon.service","avahi-daemon.socket"],
    "printing":["cups.service","cups.socket","cups.path","cups-browsed.service"],
    "bluetooth":["bluetooth.service"],
    "samba":["smbd.service","nmbd.service"],
    "remote_desktop":["gnome-remote-desktop.service"]
}'
profile_controls::_units() {
    case "$1" in
        services) jq -r '.[][]' <<<"$PROFILE_SERVICE_GROUPS" ;;
        monitor) printf '%s\n' octoshield-monitor.service ;;
    esac
}
profile_controls::_services_snapshot() {
    local control=$1 units unit load enabled active object result=''
    units=$(profile_controls::_units "$control") && [[ -n $units ]] || return 1
    while IFS= read -r unit; do
        load=$(systemctl show --property=LoadState --value "$unit") || return 1
        [[ $load != not-found ]] || continue
        [[ $load == loaded || $load == masked ]] || return 1
        enabled=$(systemctl show --property=UnitFileState --value "$unit") || return 1
        active=$(systemctl show --property=ActiveState --value "$unit") || return 1
        case "$enabled" in enabled | enabled-runtime | disabled | masked | masked-runtime | static | indirect | alias) ;; *) return 1 ;; esac
        case "$active" in active | inactive | failed) ;; *) return 1 ;; esac
        object=$(jq -cn --arg unit "$unit" --arg enabled "$enabled" --arg active "$active" '{unit:$unit,enabled:$enabled,active:$active}') || return 1
        result+="$object"$'\n'
    done <<<"$units"
    jq -sc '{units:.}' <<<"$result"
}
profile_controls::snapshot() {
    case "$1" in
        firewall) profile_controls::_firewall_snapshot ;;
        network) profile_controls::_network_snapshot ;;
        services | monitor) profile_controls::_services_snapshot "$1" ;;
        *) return 1 ;;
    esac
}
# The editor and verifier use the same effective choices. A profile's general
# automatic connection switch applies only to Wi-Fi. Preserve explicit false.
profile_controls::_network_expected() {
    jq -ce --argjson config "$2" --argjson baseline "$3" \
        --arg defaults "$PROFILE_NETWORK_DEFAULTS" --arg mode "$PROFILE_NETWORK_MODE" '
      def settings: split("\n") | map(gsub("^\\s+|\\s+$";"") | select(length>0 and (startswith("#")|not)) | sub("\\s*=\\s*";"="));
      (.config.exists and .config.mode==$mode and (.config.content|settings)==($defaults|settings)) as $shared_ok |
      ($baseline.before.connections|INDEX(.uuid)) as $original |
      .connections | map(. as $c | ($config.connections[.uuid]//{}) as $override |
        (if $override|has("discovery") then $override.discovery else $config.discovery end) as $discovery |
        (.type=="wifi" or .type=="802-11-wireless") as $wireless |
        {key:.uuid, value:(
          {llmnr:(if $discovery then "2" else "0" end)} | .mdns=.llmnr |
          if $wireless then .mac=($override.mac//"stable") else . end |
          if $override|has("autoconnect") then .autoconnect=(if $override.autoconnect then "yes" else "no" end)
          elif $wireless and ($config.autoconnect|not) then .autoconnect="no"
          elif $wireless and $baseline.policy.autoconnect==false and
               $baseline.policy.connections[$c.uuid].autoconnect==null and $original[$c.uuid].autoconnect=="yes"
          then .autoconnect="yes"
          else . end
        )}) | from_entries | {shared_ok:$shared_ok,connections:.}' <<<"$1"
}

# Return only supported comparison fields. The shared file can contain private
# information, so record whether it changed without returning its contents.
profile_controls::_network_differences() {
    jq -cn --argjson previous "$1" --argjson current "$2" --argjson policy "${3:-null}" '
        def display($key):
          if $key=="discovery" then
            if .llmnr=="0" and .mdns=="0" then "Off" elif .llmnr=="2" and .mdns=="2" then "On"
            else "mDNS \(.mdns), LLMNR \(.llmnr)" end
          elif $key=="autoconnect" then (if .autoconnect=="yes" then "On" elif .autoconnect=="no" then "Off" else "Unknown" end)
          elif $key=="mac" then (if .mac=="stable" then "Stable" elif .mac=="permanent" then "Permanent" else (.mac//"") end)
          else .type end;
        ($previous.connections|INDEX(.uuid)) as $old |
        [ $current.connections[] as $row | $row.uuid as $uuid |
          $old[$uuid] as $prior | ($policy.connections[$uuid]//$prior) as $wanted |
          ["type","autoconnect","discovery","mac"][] as $field |
          select($wanted!=null and ($wanted|has(if $field=="discovery" then "mdns" else $field end))) |
          (($prior//$row)|display($field)) as $recorded |
          ($wanted|display($field)) as $expected |
          ($row|display($field)) as $saved |
          select($recorded!=$saved or $expected!=$saved) |
          {uuid:$uuid,field:$field,expected:$expected,saved:$saved,recorded:$recorded,external:($recorded!=$saved)}
        ] + (($previous.config!=$current.config) as $external |
            if $policy.shared_ok==false then
              [{uuid:"",field:"shared",mismatch:true,external:$external,expected:"Profile defaults",saved:"Different"}]
            elif $external and $policy==null then
              [{uuid:"",field:"shared",external:true,expected:"Recorded configuration",saved:"Changed configuration"}]
            else [] end)'
}

profile_controls::_network_changes() {
    local line changes
    changes=$(jq -r '.[] |
      if .field=="shared" then "NetworkManager global OctoShield configuration changed (content, presence or permissions). Inspect /etc/NetworkManager/conf.d/90-octoshield.conf before accepting."
      else "Connection \(.uuid): \(.field) \(.expected|tojson) -> \(.saved|tojson)" end' <<<"$1") || return 1
    while IFS= read -r line; do [[ -z $line ]] || core::log "$line" || return 1; done <<<"$changes"
}
profile_controls::conflict() {
    local control=$1 saved current expected file snapshot=${4-} policy=null differences
    file="$(profile_controls::_directory)/$control.json"
    [[ -e $file || -L $file || -n ${2-} ]] || return 0
    saved=$(profile_controls::_read "$control") || return 1
    [[ -n $snapshot ]] || snapshot=$(profile_controls::snapshot "$control") || return 1
    if [[ $control == monitor && -n ${2-} ]]; then
        [[ "$saved $snapshot" == "$2" ]] && return 0
        core::die 'Monitoring or its recovery record changed during review. Check the collector in Settings.'
        return 1
    fi
    expected=$(jq -r .expected <<<"$saved") || return 1
    current=$(profile_controls::_hash <<<"$snapshot") || return 1
    [[ $current == "$expected" ]] || {
        if [[ $control == firewall ]] && profile_controls::_runtime_narrowed "$saved"; then return 0; fi
        if [[ $control == network ]]; then
            # Only a write needs strict outside-edit checks. Inventory churn
            # never changes a permission. Restore checks the complete baseline.
            if [[ -n ${3-} ]]; then policy=$(profile_controls::_network_expected "$snapshot" "$3" "$saved") || return 1; fi
            differences=$(profile_controls::_network_differences "$(jq -c '.observed//.before' <<<"$saved")" "$snapshot" "$policy" |
                jq -ce '[.[] | select(.external)]') || return 1
            [[ $differences != '[]' ]] || return 0
            profile_controls::_network_changes "$differences" || return 1
            core::die 'Review the external settings before applying changes. Use octoshield connections reconcile.'
            return 1
        fi
        if [[ $control == monitor ]]; then
            core::die 'Monitoring changed outside OctoShield. Check octoshield monitor status.'
            return 1
        fi
        core::die "$control changed outside OctoShield, or a previous operation was interrupted. Review the current policy and saved baseline before continuing; no external changes were overwritten."
        return 1
    }
}
profile_controls::_capture() {
    local control=$1 directory before document
    directory=$(profile_controls::_directory) || return 1
    [[ ! -e $directory/$control.json && ! -L $directory/$control.json ]] || return 0
    before=$(profile_controls::snapshot "$control") || return 1
    if [[ $control == firewall ]]; then
        [[ ! -e $directory/firewall-baseline && ! -L $directory/firewall-baseline ]] || {
            core::die 'An incomplete firewall baseline already exists; inspect recovery files.'
            return 1
        }
        install -d -m 0700 -o root -g root "$CORE_STATE/profiles" "$directory" "$directory/firewall-baseline" || return 1
        cp -a -- "$PROFILE_ETC/ufw" "$directory/firewall-baseline/ufw" || return 1
        cp -a -- "$PROFILE_ETC/default/ufw" "$directory/firewall-baseline/default-ufw" || return 1
    fi
    document=$(jq -cn --argjson before "$before" --arg expected "$(profile_controls::_hash <<<"$before")" '{schema:1,before:$before,expected:$expected,desired:""}') || return 1
    profile_controls::_write "$control" "$document"
}
# A per-connection save can succeed while other profile settings are pending.
# Only associate a policy with the readback when the entire control matches it.
profile_controls::verify_and_record() {
    local control=$1 profile=$2 current=$3 saved desired policy
    saved=$(profile_controls::_read "$control") || return 1
    policy=$(profiles::get "$profile" "$control") || return 1
    profile_controls::_satisfies "$control" "$policy" "$current" "$saved" || return 5
    desired=$(profile_controls::_hash <<<"$policy") || return 1
    saved=$(jq -c --arg desired "$desired" --argjson policy "$policy" '.desired=$desired|.policy=$policy' <<<"$saved") || return 1
    profile_controls::_write "$control" "$saved"
}
profile_controls::_record_actual() {
    local control=$1 current=${2-} saved=${3-} expected
    [[ -n $saved ]] || saved=$(profile_controls::_read "$control") || return 1
    [[ -n $current ]] || current=$(profile_controls::snapshot "$control") || return 1
    expected=$(profile_controls::_hash <<<"$current") || return 1
    saved=$(jq -c --arg expected "$expected" --argjson observed "$current" '.expected=$expected|.observed=$observed' <<<"$saved") || return 1
    profile_controls::_write "$control" "$saved"
}
# Inactive UFW hides saved rules. Inspect its files and both live families
# before offering a replacement, then repeat the guard before mutation.
profile_controls::_firewall_replacement() {
    local defaults="$PROFILE_ETC/default/ufw" file snapshot rules blocked preview
    local -a files=()
    core::safe_file "$defaults" 1048576 && profile_firewall::defaults "$defaults" review || return 1
    for file in "$PROFILE_ETC/ufw/user.rules" "$PROFILE_ETC/ufw/user6.rules"; do
        [[ -e $file || -L $file ]] || continue
        core::safe_file "$file" 1048576 || return 1
        files+=("$file")
    done
    snapshot=$(profile_controls::_firewall_snapshot) || return 1
    rules=$(jq -er '.ipv4,.ipv6' <<<"$snapshot") || return 1
    # Only incoming grants may be replaced. UFW also ships dormant helper
    # chains for rate limits. A jump to one is a restriction, its mere
    # definition is not.
    blocked=$(awk '
        $1==":OUTPUT" && $2!="ACCEPT" {print; exit}
        $1=="###" && $2=="tuple" && $3=="###" && $4!="allow" {print; exit}
        $1~/^-(A|I)$/ && $2~/^ufw6?-user-(input|output|forward)$/ {
          if ($2!~/^ufw6?-user-input$/ || $(NF-1)!="-j" || $NF!="ACCEPT") {print; exit}
        }' - "${files[@]}" <<<"$rules") || return 1
    if [[ -n $blocked ]]; then
        blocked=$(LC_ALL=C sed -n l <<<"${blocked:0:512}") || return 1
        core::die "Review this administrator restriction or unsupported rule in UFW. OctoShield cannot safely replace it: $blocked"
        return 1
    fi
    [[ ${1-} == review ]] || return 0
    preview=$(awk '/^[[:space:]]*(IPV6|DEFAULT_(INPUT|OUTPUT|FORWARD)_POLICY)[[:space:]]*=/ ||
      $2~/^ufw6?-user-input$/ {print}' "$defaults" "${files[@]}") || return 1
    preview=$(printf '%s\n%s\n' "$(jq -r .status <<<"$snapshot")" "$preview" | LC_ALL=C sed -n l) || return 1
    if ((${#preview} > 65536)); then
        core::die 'The current UFW rules exceed the safe review limit. Inspect the firewall manually before switching.'
        return 1
    fi
    core::log 'Current UFW status, defaults and saved input grants to replace:'
    printf '%s\n' "$preview" >&2
}

# Equivalent profiles can share verified host policy. A timed grant still
# belongs to its original profile and activation.
profile_controls::_same_firewall() {
    local saved
    saved=$(profile_controls::_read firewall 2>/dev/null) || return 1
    jq -e --argjson target "$1" '.policy==$target and all(.policy.rules[]; .expires_at==0)' <<<"$saved" >/dev/null &&
        profile_controls::_firewall_verified "$1" >/dev/null 2>&1
}

profile_controls::preflight() {
    local control=$1 profile=$2 config=${3-} command value snapshot=${5-}
    [[ -n $config ]] || config=$(profiles::get "$profile" "$control") || return 1
    [[ -n $snapshot ]] || snapshot=$(profile_controls::snapshot "$control") || return 1
    case "$control" in
        firewall)
            if ! command -v ufw >/dev/null 2>&1 || ! command -v iptables-save >/dev/null 2>&1 || ! command -v ip6tables-save >/dev/null 2>&1; then
                core::die 'Install UFW and its packet filter tools before switching firewall profiles.'
                return 1
            fi
            for command in ufw iptables ip6tables iptables-save ip6tables-save; do command -v "$command" >/dev/null 2>&1 || return 1; done
            [[ -f $PROFILE_ETC/default/ufw && -d $PROFILE_ETC/ufw ]] || return 1
            profile_controls::_standard_ufw_hooks || return 1
            if profile_controls::_same_firewall "$config"; then
                core::log 'Existing firewall permissions verified. No replacement needed.'
                profile_controls::conflict firewall "" "" "$snapshot"
                return
            fi
            profile_controls::_firewall_replacement review || return 1
            profile_controls::_expiry_ready "$config" || return 1
            core::log 'Multicast discovery (mDNS/SSDP) requires explicit firewall exceptions in every profile; essential DHCP, ICMP and established connections remain available.'
            core::log 'Replace UFW exceptions with this profile, deny unsolicited incoming and forwarded traffic and allow outgoing IPv4/IPv6. The original UFW policy is retained for restoration. Established connections may continue. Review Docker forwarding separately.'
            [[ -n ${3-} ]] || profiles::_review_rules "$config" || return 1
            ;;
        network)
            command -v nmcli >/dev/null 2>&1 || {
                core::die 'NetworkManager is required for network profiles.'
                return 1
            }
            core::log 'Apply saved Wi-Fi and Ethernet settings. Discovery and MAC changes take effect after a manual reconnect.'
            jq -r '"  Automatic Wi-Fi connections " + (if .autoconnect then "follow Ubuntu, restoring known choices after a restriction" else "off" end) +
                ". Discovery " + (if .discovery then "on" else "off" end) + ". Wi-Fi MAC addresses stay stable by default."' <<<"$config" >&2 || return 1
            ;;
        services)
            core::log 'Disabled services stop and are masked. SSH or remote desktop sessions may disconnect. Keep a wired or built-in keyboard available before disabling Bluetooth.'
            local baseline
            baseline=$(profile_controls::_read services 2>/dev/null) || baseline=$(jq -c '{before:.}' <<<"$snapshot") || return 1
            value=$(profile_controls::_service_checks "$snapshot" "$config" "$baseline") || return 1
            jq -r '[.[]|select(.verified|not)] | unique_by(.group)[] | "  " + (.group | gsub("_"; " ") | (.[0:1]|ascii_upcase) + .[1:]) + " " + .policy' <<<"$value" >&2 || return 1
            profile_controls::_required_services "$value" || return 1
            ;;
        monitor)
            if jq -e .enabled <<<"$config" >/dev/null; then core::log 'Enable system monitoring.'; else core::log 'Disable system monitoring.'; fi
            value=$(systemctl show --property=LoadState --value octoshield-monitor.service) || return 1
            [[ $value == loaded ]] || {
                core::die 'The collector is missing or masked. Check octoshield monitor status.'
                return 1
            }
            ;;
        *) return 1 ;;
    esac
    profile_controls::conflict "$control" "${4-}" "$config" "$snapshot"
}
profile_controls::_permanent_rules() {
    local profile=$1 config=$2 identifier ports protocol source interface rows family network line native port
    local -a args=() lists=()
    # Group only permanent permissions with the same owner and scope. UFW
    # accepts at most 15 ports per rule, while a profile group can hold 32.
    rows=$(jq -r '
        .rules | map(select(.expires_at==0)) |
        group_by([(.group//.id),.protocol,.source,.interface])[] | sort_by(.port) |
        range(0;length;15) as $i | .[$i:$i+15] |
        [ (.[0].group//.[0].id), (map(.port)|join(",")), .[0].protocol, .[0].source, .[0].interface ] | @tsv' <<<"$config") || return 1
    while IFS=$'\t' read -r identifier ports protocol source interface; do
        [[ -n $ports ]] || continue
        profiles::valid_ports "$ports" 15 && profiles::valid_source "$source" && profiles::valid_interface "$interface" || return 1
        args=(allow in)
        [[ $interface == any ]] || args+=(on "$interface")
        args+=(proto "$protocol" from "$source" to any port)
        if [[ ${3-} != delete ]]; then
            ufw "${args[@]}" "$ports" comment "OctoShield:$profile:$identifier" || return 1
            continue
        fi
        # Older versions installed separate rules for the same saved group.
        # Match the exact list and scope in the already verified snapshot.
        IFS=, read -r -a lists <<<"$ports"
        if [[ $ports == *,* ]]; then
            family=4
            [[ $source != *:* ]] || family=6
            network=$(profile_firewall::_network "$family" "$source") || return 1
            native=$(jq -er --arg key "ipv$family" '.observed[$key]' <<<"$4") || return 1
            while IFS= read -r line; do
                [[ $line == "-A ufw${family#4}-user-input "* && $line == *" --dports $ports "* ]] || continue
                if [[ $(profile_firewall::_rule "$family" "$line" 0 grouped) == "$family|$protocol|$ports|$network|$interface|0" ]]; then
                    lists=("$ports")
                    break
                fi
            done <<<"$native"
        fi
        for port in "${lists[@]}"; do ufw --force delete "${args[@]}" "$port" || return 1; done
    done <<<"$rows"
}
profile_controls::_firewall_apply() {
    local profile=$1 defaults listing count index config
    config=$(profiles::get "$profile" firewall) || return 1
    profile_controls::_expiry_ready "$config" || return 1
    if [[ $config == *'"activation"'* ]]; then access::check_activations "$config" || return 1; fi
    profile_controls::_restrict_discovery || return 1
    defaults=$(controls::ufw_defaults "$PROFILE_ETC/default/ufw") || return 1
    core::write_file "$PROFILE_ETC/default/ufw" 0644 <<<"$defaults" || return 1
    ufw default deny incoming || return 1
    ufw default deny routed || return 1
    ufw default allow outgoing || return 1
    # Reload an already active firewall to install IPv6 before rule switching.
    # There is deliberately no reset or disable: old grants are removed before
    # new grants are added, so the transition only narrows then expands.
    ufw --force enable || return 1
    # Timed rules deliberately exist only in the kernel. Reload the permanent
    # policy first so numbered UFW deletions refer to matching disk/kernel rules.
    ufw reload || return 1
    listing=$(LC_ALL=C ufw status numbered) || return 1
    count=$(awk '/^\[[[:space:]]*[0-9]+\]/ {n++} END {print n+0}' <<<"$listing") || return 1
    for ((index = count; index > 0; index--)); do ufw --force delete "$index" || return 1; done
    profile_controls::_permanent_rules "$profile" "$config" || return 1
    ufw logging low || return 1
    ufw reload || return 1
    if [[ $config == *'"activation"'* ]]; then access::check_activations "$config" || return 1; fi
    profile_firewall::temporary_apply "$config" || return 1
    if ! profile_controls::_firewall_verified "$config"; then
        # Finite grants must not survive a failed first application without an
        # active profile/expiry record. The disk policy contains permanent only.
        ufw reload || core::log 'Failed to remove temporary permissions after verification failure; inspect the native firewall immediately.'
        return 1
    fi
}
# Apply, edit and restore go through NetworkManager. The private baseline
# contains only the managed fields, never copies of connection keyfiles.
profile_controls::_network_modify() {
    local rows uuid auto llmnr mdns mac
    local -a args
    rows=$(jq -r --argjson wanted "$2" '
        .connections[] | . as $now | $wanted[.uuid] as $target |
        select($target!=null) |
        [.uuid, (["autoconnect","llmnr","mdns","mac"][] as $key |
           if $target[$key]!=null and $now[$key]!=$target[$key] then $target[$key] else "=" end)] |
        select(any(.[1:][]; .!="=")) | join("|")' <<<"$1") || return 1
    while IFS='|' read -r uuid auto llmnr mdns mac; do
        [[ -n $uuid ]] || continue
        args=()
        [[ $auto == "=" ]] || args+=(connection.autoconnect "$auto")
        [[ $llmnr == "=" ]] || args+=(connection.llmnr "$llmnr")
        [[ $mdns == "=" ]] || args+=(connection.mdns "$mdns")
        [[ $mac == "=" ]] || args+=(802-11-wireless.cloned-mac-address "$mac")
        nmcli connection modify uuid "$uuid" "${args[@]}" || return 1
    done <<<"$rows"
}
profile_controls::_network_apply() {
    local config=$1 before snapshot policy updated
    before=$(profile_controls::_read network) || return 1
    snapshot=$(profile_controls::_network_snapshot) || return 1
    policy=$(profile_controls::_network_expected "$snapshot" "$config" "$before") || return 1
    # Keep an original for a network first affected after profile setup.
    updated=$(jq -c --argjson current "$snapshot" --argjson policy "$policy" '
        (.before.connections|INDEX(.uuid)) as $known |
        .before.connections += [$current.connections[] |
            select($known[.uuid]==null and .!=(.+$policy.connections[.uuid]))] |
        .before.connections |= sort_by(.uuid)' <<<"$before") || return 1
    [[ $updated == "$before" ]] || profile_controls::_write network "$updated" || return 1
    if ! jq -e .shared_ok <<<"$policy" >/dev/null; then
        core::write_file "$PROFILE_ETC/NetworkManager/conf.d/90-octoshield.conf" "$PROFILE_NETWORK_MODE" <<<"$PROFILE_NETWORK_DEFAULTS" || return 1
        nmcli general reload conf || return 1
    fi
    profile_controls::_network_modify "$snapshot" "$(jq -c .connections <<<"$policy")"
}
profile_controls::_unit_restore() {
    local unit=$1 enabled=$2 active=$3
    systemctl unmask "$unit" || return 1
    case "$enabled" in
        enabled) systemctl enable "$unit" || return 1 ;;
        enabled-runtime) systemctl enable --runtime "$unit" || return 1 ;;
        disabled) systemctl disable "$unit" || return 1 ;;
        masked)
            systemctl mask --now "$unit" || return 1
            return 0
            ;;
        masked-runtime)
            systemctl mask --runtime --now "$unit" || return 1
            return 0
            ;;
        static | indirect | alias) ;;
        *) return 1 ;;
    esac
    if [[ $active == active ]]; then systemctl start "$unit"; else systemctl stop "$unit"; fi
}
# The preview, writer, verifier and private diagnostics all use this plan.
# Without an assignment, inspect the same stopped/masked condition as status.
profile_controls::_service_checks() {
    jq -ce --argjson groups "$PROFILE_SERVICE_GROUPS" --argjson config "$2" --argjson saved "$3" '
        INDEX(.units[]; .unit) as $now |
        INDEX($saved.before.units[]?; .unit) as $before |
        INDEX($saved.observed.units[]?; .unit) as $last |
        [$groups | to_entries[] | .key as $group | .value[0] as $required | .value[] as $unit |
         ($unit==$required or $unit=="nmbd.service") as $primary |
         $config[$group] as $policy | $now[$unit] as $actual |
         ($before[$unit]//{enabled:"disabled",active:"inactive"}) as $original |
         ($unit==$required and $policy=="enabled" and $actual==null) as $missing |
         ($saved.policy!=null and $saved.policy[$group]!=$policy) as $edited |
         select($actual or $missing or $last[$unit] or ($edited and $unit==$required)) |
         {unit:$unit,group:$group,primary:$primary,policy:$policy,actual:$actual,original:$original,
          missing:$missing,edited:$edited,previous:$last[$unit],
          changed:($saved.observed!=null and $last[$unit]!=$actual)} +
         (if $missing then {expected:"installed, enabled and active",verified:false}
          elif $actual==null then {expected:"absent or configured as requested",verified:true}
          elif $config==null then {expected:"masked and inactive",verified:($actual.enabled=="masked" and $actual.active=="inactive")}
          elif $policy=="disabled" then {expected:"masked and stopped",verified:($actual.enabled=="masked" and $actual.active!="active")}
          elif $policy=="enabled" and $primary then {expected:"enabled and active",verified:($actual.enabled=="enabled" and $actual.active=="active")}
          elif $policy=="enabled" then {expected:"unmasked",verified:($actual.enabled!="masked" and $actual.enabled!="masked-runtime")}
          elif $policy=="baseline" then {expected:($original.enabled+", "+$original.active),verified:($actual.enabled==$original.enabled and $actual.active==$original.active)}
          else error("Invalid service policy") end)]' <<<"$1"
}
profile_controls::_required_services() {
    local missing
    missing=$(jq -r '[.[]|select(.missing)|.group][0]//empty' <<<"$1") || return 1
    [[ -z $missing ]] || {
        core::die "Cannot enable $missing: its primary service is not installed."
        return 1
    }
}
profile_controls::_services_apply() {
    local profile=$1 config baseline snapshot checks
    config=$(profiles::get "$profile" services) || return 1
    baseline=$(profile_controls::_read services) || return 1
    snapshot=$(profile_controls::_services_snapshot services) || return 1
    checks=$(profile_controls::_service_checks "$snapshot" "$config" "$baseline") || return 1
    profile_controls::_required_services "$checks" || return 1
    profile_controls::_write_services "$checks"
}
profile_controls::_write_services() {
    local plan unit policy primary enabled active
    plan=$(jq -r '.[]|select(.actual and (.verified|not))|[.unit,.policy,.primary,.original.enabled,.original.active]|@tsv' <<<"$1") || return 1
    [[ -n $plan ]] || return 0
    # Socket/path dependencies must be unmasked before any primary is started.
    while IFS=$'\t' read -r unit policy _; do
        core::backup "/etc/systemd/system/$unit" || return 1
        [[ $policy == disabled ]] || systemctl unmask "$unit" || return 1
    done <<<"$plan"
    while IFS=$'\t' read -r unit policy primary enabled active; do
        case "$policy" in
            disabled) systemctl mask --now "$unit" || return 1 ;;
            enabled) [[ $primary != true ]] || systemctl enable --now "$unit" || return 1 ;;
            baseline) profile_controls::_unit_restore "$unit" "$enabled" "$active" || return 1 ;;
            *) return 1 ;;
        esac
    done <<<"$plan"
}
profile_controls::apply() {
    local control=$1 profile=$2 success=0 value current
    if [[ $control == network ]]; then value=$(profiles::get "$profile" network) || return 1; fi
    profile_controls::conflict "$control" "${3-}" "${value-}" || return 1
    if [[ $control == firewall ]]; then
        value=$(profiles::get "$profile" firewall) || return 1
        profile_controls::_same_firewall "$value" && return 0
        profile_controls::_firewall_replacement || return 1
    fi
    profile_controls::_capture "$control" || return 1
    case "$control" in
        firewall) profile_controls::_firewall_apply "$profile" && success=1 ;;
        network) profile_controls::_network_apply "$value" && success=1 ;;
        services) profile_controls::_services_apply "$profile" && success=1 ;;
        monitor)
            value=$(profiles::get "$profile" monitor.enabled) || return 1
            if [[ $value == true ]]; then
                systemctl enable --now octoshield-monitor.service && success=1
            else systemctl disable --now octoshield-monitor.service && success=1; fi
            ;;
        *) return 1 ;;
    esac
    # Record partial effects too, so an explicitly requested restore can recover
    # a failed first adoption. A crash before this record remains a conflict.
    # Check the same readback we record. A missing snapshot cannot verify
    # success, even for controls where an empty list would otherwise pass.
    if ! current=$(profile_controls::snapshot "$control") || [[ -z $current ]]; then
        ((success == 0)) || return 5
        return 1
    fi
    profile_controls::_record_actual "$control" "$current" || return 1
    ((success == 1)) || return 1
    profile_controls::verify_and_record "$control" "$profile" "$current"
}
profile_controls::_restore_native() {
    local control=$1 saved before directory temporary unit enabled active content mode current restore_expected preview
    directory=$(profile_controls::_directory) || return 1
    [[ -e $directory/$control.json ]] || {
        core::die "No original $control baseline is available. Check recovery records before retrying."
        return 1
    }
    profile_controls::conflict "$control" || return 1
    saved=$(profile_controls::_read "$control") || return 1
    before=$(jq -c .before <<<"$saved") || return 1
    if [[ $control == network ]]; then
        current=$(profile_controls::_network_snapshot) || return 1
        restore_expected=$(jq -c --argjson baseline "$before" '
            .config=$baseline.config |
            .connections|=map(. as $connection | ([$baseline.connections[]|select(.uuid==$connection.uuid)][0]//$connection))' <<<"$current") || return 1
        preview=$(profile_controls::_network_differences "$current" "$restore_expected") || return 1
        profile_controls::_network_changes "$preview" || return 1
        core::log 'Restore the displayed saved settings. Connections absent from the baseline are retained; deleted connections are not recreated. Active connections are not reconnected.'
        core::confirm 'Restore these saved NetworkManager settings?' || return 3
        [[ $(profile_controls::_read network) == "$saved" && $(profile_controls::_network_snapshot) == "$current" ]] || {
            core::die 'Network settings or the recovery baseline changed during review. Refresh and review again.'
            return 1
        }
    elif [[ $control == services || $control == monitor ]]; then
        current=$(profile_controls::_services_snapshot "$control") || return 1
        jq -e --argjson before "$before" '[.units[].unit] == [$before.units[].unit]' <<<"$current" >/dev/null || {
            core::die 'The installed services differ from the original baseline. Review the unit list before restoring.'
            return 1
        }
        jq -r --argjson before "$before" '
            .units | to_entries[] | $before.units[.key] as $original |
            "\(.value.unit) · \(.value.enabled), \(.value.active) → \($original.enabled), \($original.active)"' <<<"$current" || return 1
        core::confirm 'Restore these original service states? Starting or stopping services can affect access and monitoring.' || return 3
    fi
    if [[ $control != firewall ]]; then
        [[ $(profile_controls::_read "$control") == "$saved" ]] && profile_controls::conflict "$control" || return 1
        PROFILE_RESTORE_STARTED=true
    fi
    case "$control" in
        firewall)
            profile_controls::firewall_baseline_available || {
                core::die 'The original firewall baseline is missing, unsafe or differs from its saved fingerprint. Recovery evidence was retained.'
                return 1
            }
            if ! profile_controls::_firewall_paths_safe; then
                core::die 'Current firewall paths are unsafe; the original baseline was not installed.'
                return 1
            fi
            current=$(profile_controls::snapshot firewall) || return 1
            preview=$(profile_controls::_firewall_restore_preview "$saved") || {
                core::die 'The complete original firewall policy cannot be previewed within the safe display limit. Inspect the retained baseline manually; nothing was restored.'
                return 1
            }
            preview=$(printf '%s\n' "$preview" | LC_ALL=C sed -n l) || return 1
            ((${#preview} <= 65536)) || {
                core::die 'The escaped original firewall policy exceeds the review limit. Inspect the retained baseline manually; nothing was restored.'
                return 1
            }
            core::log 'Review the original firewall state, recorded input rules and retained configuration below. Non-printing characters are escaped.' || return 1
            printf '%s\n' "$preview" || return 1
            core::log 'Restore reinstates these saved UFW settings and exceptions. Other protection areas and unrelated container forwarding rules are not restored.' || return 1
            if [[ $(jq -r .status <<<"$before") == 'Status: inactive' ]]; then
                core::log 'Warning: UFW will be disabled because the original firewall was inactive. Services may become reachable from other devices.'
            fi
            # A declined review is distinct from a failed native restoration;
            # callers preserve the existing result for this no-change outcome.
            core::confirm 'Restore this displayed original firewall state and saved exceptions?' || return 3
            if [[ $(profile_controls::_read firewall) != "$saved" || $(profile_controls::snapshot firewall) != "$current" ]] ||
                ! profile_controls::firewall_baseline_available; then
                core::die 'The firewall or original recovery evidence changed during review. Nothing was restored; refresh and review again.'
                return 1
            fi
            # Retain the original evidence in this transaction as well as its
            # management location, so a later cleanup error cannot destroy it.
            core::backup "$directory/firewall.json" || return 1
            core::backup "$directory/firewall-baseline" || return 1
            core::backup "$PROFILE_ETC/ufw" || return 1
            core::backup "$PROFILE_ETC/default/ufw" || return 1
            temporary=$(mktemp -d "$PROFILE_ETC/.octoshield-ufw.XXXXXX") || return 1
            cp -a -- "$directory/firewall-baseline/ufw" "$temporary/ufw" || return 1
            cp -a -- "$directory/firewall-baseline/default-ufw" "$temporary/default-ufw" || return 1
            [[ $(profile_controls::_tree_hash "$temporary/ufw" "$temporary/default-ufw") == "$(jq -r .config <<<"$before")" ]] || {
                core::die 'The staged original firewall files did not match their saved fingerprint; nothing was restored.'
                return 1
            }
            # Staging and backup can take time. Preserve any native change that
            # appeared after the reviewed conflict check rather than replacing it.
            if [[ $(profile_controls::_read firewall) != "$saved" || $(profile_controls::snapshot firewall) != "$current" ]] ||
                ! profile_controls::firewall_baseline_available; then
                core::die 'The firewall or saved recovery evidence changed during staging; nothing was restored.'
                return 1
            fi
            profile_controls::conflict firewall || return 1
            PROFILE_RESTORE_STARTED=true
            mv -- "$PROFILE_ETC/ufw" "$temporary/replaced" || return 1
            if ! mv -- "$temporary/ufw" "$PROFILE_ETC/ufw"; then
                mv -- "$temporary/replaced" "$PROFILE_ETC/ufw" || :
                return 1
            fi
            mode=$(stat -c %a -- "$temporary/default-ufw") || return 1
            core::write_file "$PROFILE_ETC/default/ufw" "$mode" <"$temporary/default-ufw" || return 1
            chown --reference="$temporary/default-ufw" -- "$PROFILE_ETC/default/ufw" || return 1
            if [[ $(jq -r .status <<<"$before") == *'Status: active'* ]]; then
                ufw --force enable && ufw reload || return 1
            else ufw --force disable || return 1; fi
            profile_controls::_firewall_restore_verified "$before" || {
                core::die 'The original firewall files or effective UFW state did not verify after restoration. The baseline and transaction were retained for recovery.'
                return 5
            }
            rm -rf -- "$temporary" || return 1
            ;;
        network)
            if [[ $(jq -c .config <<<"$current") != "$(jq -c .config <<<"$before")" ]]; then
                if [[ $(jq -r .config.exists <<<"$before") == true ]]; then
                    content=$(jq -r .config.content <<<"$before") || return 1
                    mode=$(jq -r .config.mode <<<"$before") || return 1
                    [[ $mode =~ ^[0-7]{3,4}$ ]] || return 1
                    core::write_file "$PROFILE_ETC/NetworkManager/conf.d/90-octoshield.conf" "$mode" <<<"$content" || return 1
                else
                    core::backup "$PROFILE_ETC/NetworkManager/conf.d/90-octoshield.conf" || return 1
                    rm -f -- "$PROFILE_ETC/NetworkManager/conf.d/90-octoshield.conf" || return 1
                fi
                nmcli general reload conf || return 1
            fi
            profile_controls::_network_modify "$current" "$(jq -c '.connections|INDEX(.uuid)' <<<"$restore_expected")" || return 1
            [[ $(profile_controls::_network_snapshot) == "$restore_expected" ]] || {
                core::die 'Restored network settings did not verify. The recovery baseline has been retained.'
                return 5
            }
            ;;
        services | monitor)
            # Restore all activation dependencies before starting any primary.
            while IFS=$'\t' read -r unit enabled; do
                [[ $enabled == masked || $enabled == masked-runtime ]] || systemctl unmask "$unit" || return 1
            done < <(jq -r '.units[]|[.unit,.enabled]|@tsv' <<<"$before")
            while IFS=$'\t' read -r unit enabled active; do profile_controls::_unit_restore "$unit" "$enabled" "$active" || return 1; done < <(jq -r '.units[]|[.unit,.enabled,.active]|@tsv' <<<"$before")
            [[ $(profile_controls::_services_snapshot "$control") == "$before" ]] || {
                core::die "Restored $control settings did not verify. The recovery baseline has been retained."
                return 5
            }
            ;;
        *) return 1 ;;
    esac
    core::record "PROFILE restore $control" || return 1
    if [[ $control == firewall ]] && ! rm -rf -- "$directory/firewall-baseline"; then
        core::die 'Firewall restoration verified, but baseline cleanup failed. The original evidence remains in the saved transaction.'
        return 1
    fi
    rm -f -- "$directory/$control.json" || {
        core::die 'Restoration verified, but its tracking record could not be removed. Inspect the saved recovery transaction.'
        return 1
    }
}

profile_controls::_firewall_restore_preview() {
    local saved=$1 directory baseline recorded family file label bytes total=0
    local LC_ALL=C
    directory=$(profile_controls::_directory) || return 1
    baseline="$directory/firewall-baseline"
    recorded=$(jq -er '.before.status' <<<"$saved") || return 1
    total=${#recorded}
    ((total <= 32768)) || return 1
    printf 'Original firewall state and listed exceptions:\n%s\n' "$recorded"
    for family in ipv4 ipv6; do
        recorded=$(jq -er --arg family "$family" '.before[$family]' <<<"$saved") || return 1
        recorded=$(profile_controls::_firewall_restore_rules <<<"$recorded") || return 1
        total=$((total + ${#recorded} + 256))
        ((total <= 65536)) || return 1
        printf '\nRecorded %s UFW/input rules and default policies:\n%s\n' "$family" "$recorded"
    done
    for label in default-ufw ufw.conf sysctl.conf before.init after.init before.rules before6.rules after.rules after6.rules user.rules user6.rules; do
        if [[ $label == default-ufw ]]; then file="$baseline/default-ufw"; else file="$baseline/ufw/$label"; fi
        if [[ ! -e $file && ! -L $file ]]; then
            printf '\nRetained %s: absent\n' "$label"
            continue
        fi
        core::safe_file "$file" 1048576 || return 1
        bytes=$(stat -c %s -- "$file") || return 1
        total=$((total + bytes + 256))
        ((total <= 65536)) || return 1
        if [[ -s $file ]]; then LC_ALL=C grep -Iq . "$file" || return 1; fi
        printf '\nRetained %s:\n' "$label"
        # Bound a file that grows after stat as well. The caller checks the
        # complete escaped output and rechecks the baseline after consent.
        head -c 65537 -- "$file" || return 1
        printf '\n'
    done
}

profile_controls::_firewall_restore_rules() {
    # Empty filter tables are equivalent to their three ACCEPT policies. Ignore
    # unrelated Docker/output/forwarding jumps while checking UFW-owned chains,
    # INPUT rules and native defaults; restoring UFW must not undo those systems.
    awk '
      /^:(INPUT|FORWARD|OUTPUT) / {policy[$1]=$2; next}
      /^:ufw/ || /^-A ufw/ || /^-A INPUT / {rules=rules $0 "\n"}
      END {
        split(":INPUT :FORWARD :OUTPUT", names, " ")
        for (i=1;i<=3;i++) print names[i] " " (names[i] in policy ? policy[names[i]] : "ACCEPT")
        printf "%s", rules
      }'
}

profile_controls::_firewall_restore_verified() {
    local before=$1 current family previous_rules current_rules number inactive=false
    current=$(profile_controls::snapshot firewall) || return 1
    [[ $(jq -r .config <<<"$current") == "$(jq -r .config <<<"$before")" ]] || return 1
    [[ $(jq -r '.status|split("\n")[0]' <<<"$current") == "$(jq -r '.status|split("\n")[0]' <<<"$before")" ]] || return 1
    [[ $(jq -r .status <<<"$before") != 'Status: inactive' ]] || inactive=true
    for family in ipv4 ipv6; do
        previous_rules=$(jq -r --arg family "$family" '.[$family]' <<<"$before") || return 1
        current_rules=$(jq -r --arg family "$family" '.[$family]' <<<"$current") || return 1
        if [[ $inactive == true ]]; then
            number=${family#ipv}
            previous_rules=$(profile_firewall::_inactive "$number" "$previous_rules" snapshot) || return 1
            current_rules=$(profile_firewall::_inactive "$number" "$current_rules" snapshot) || return 1
        else
            previous_rules=$(profile_controls::_firewall_restore_rules <<<"$previous_rules") || return 1
            current_rules=$(profile_controls::_firewall_restore_rules <<<"$current_rules") || return 1
        fi
        [[ $previous_rules == "$current_rules" ]] || return 1
    done
}
profile_controls::restore() {
    local control=$1 result
    local PROFILE_RESTORE_STARTED=false
    if profile_controls::_restore_native "$control"; then return 0; else result=$?; fi
    # A rejected preflight must never accept external state as our own work.
    if [[ $PROFILE_RESTORE_STARTED == true ]]; then
        # Read by core::finish_change in the shared transaction handler.
        # shellcheck disable=SC2034
        CORE_PARTIAL=true
        profile_controls::_record_actual "$control" || :
    fi
    return "$result"
}
profile_controls::verify() {
    local control=$1 profile saved current expected desired state summary document config disabled=false
    profiles::valid_control "$control" || return 1
    document=$(profiles::state) || return 1
    profile=$(jq -er --arg c "$control" '.active[$c]' <<<"$document") || return 1
    if [[ $control == firewall && $profile != unmanaged ]]; then
        profile_controls::firewall_observe "$profile"
        return
    fi
    if [[ $profile == unmanaged ]]; then
        state=unknown
        summary='No profile controls this area; inspect its native state.'
    elif ! saved=$(profile_controls::_read "$control") || ! current=$(profile_controls::snapshot "$control"); then
        state=unknown
        summary='Native policy or saved verification data could not be read.'
    else
        expected=$(jq -r .expected <<<"$saved") || return 1
        config=$(jq -ce --arg p "$profile" --arg c "$control" '.profiles[$p][$c]' <<<"$document") || return 1
        desired=$(profile_controls::_hash <<<"$config") || return 1
        if [[ $control != network && $(profile_controls::_hash <<<"$current") != "$expected" ]]; then
            state=partial
            if [[ $control == monitor ]]; then
                summary='Monitoring changed outside OctoShield. Review the collector in Settings.'
            else summary='Native policy differs from the last applied profile; review external changes.'; fi
        elif [[ $(jq -r .desired <<<"$saved") != "$desired" ]]; then
            state=partial
            summary='Profile settings were edited. Apply the profile to activate them.'
        elif ! profile_controls::_satisfies "$control" "$config" "$current" "$saved"; then
            state=partial
            summary='Native settings do not satisfy the selected profile.'
        elif [[ $control == monitor ]] && jq -e '.enabled==false' <<<"$config" >/dev/null; then
            state=inactive
            disabled=true
            summary="Monitoring is disabled as configured in $profile."
        elif [[ $control == services ]]; then
            state=active
            if jq -e 'all(.[]; .=="disabled")' <<<"$config" >/dev/null; then
                disabled=true
                summary="Known system sharing services are stopped or absent as configured in $profile."
            else
                summary="Sharing services match $profile. Services set to disabled are stopped or absent."
            fi
        elif [[ $control == network && ${2-} != saved ]]; then
            connections::verify_runtime "$current"
            return
        else
            state=active
            summary="Verified native policy matches $profile."
        fi
    fi
    jq -cn --arg state "$state" --arg summary "$summary" --argjson disabled "$disabled" \
        '{state:$state,summary:$summary} + (if $disabled then {disabled_by_profile:true} else {} end)'
}

# A successful command is not proof of the requested state. Compare observed
# native settings to desired policy in addition to detecting later drift.
profile_controls::_satisfies() {
    local control=$1 config=$2 current=$3 baseline=$4 policy
    case "$control" in
        firewall) profile_controls::_firewall_verified "$config" && profile_controls::_expiry_ready "$config" ;;
        monitor)
            if [[ $(jq -r .enabled <<<"$config") == true ]]; then
                jq -e 'any(.units[]; .unit=="octoshield-monitor.service" and .enabled=="enabled" and .active=="active")' <<<"$current" >/dev/null
            else jq -e 'all(.units[]; .enabled!="enabled" and .enabled!="enabled-runtime" and .active!="active")' <<<"$current" >/dev/null; fi
            ;;
        network)
            policy=$(profile_controls::_network_expected "$current" "$config" "$baseline") || return 1
            jq -e --argjson policy "$policy" '$policy.shared_ok and all(.connections[]; .==(.+$policy.connections[.uuid]))' <<<"$current" >/dev/null
            ;;
        services)
            policy=$(profile_controls::_service_checks "$current" "$config" "$baseline") || return 1
            jq -e 'all(.[]; .verified)' <<<"$policy" >/dev/null
            ;;
        *) return 1 ;;
    esac
}
profile_controls::expiry_due() {
    local saved now profile desired
    saved=$(profile_controls::_read firewall) || return 1
    now=$(date +%s) || return 1
    if jq -e --argjson now "$now" 'any(.policy.rules[]?; .expires_at>0 and .expires_at<=$now)' <<<"$saved" >/dev/null; then return 0; fi
    # A previous process may have committed adapter bookkeeping and then exited
    # before the profile document was saved. Retry that harmless reconciliation
    # without applying any pending edit or adding a native permission.
    profile=$(profiles::active firewall) || return 1
    [[ $profile != unmanaged ]] || return 1
    desired=$(profiles::get "$profile" firewall) || return 1
    jq -e --argjson now "$now" 'any(.rules[]; .expires_at>0 and .expires_at<=$now)' <<<"$desired" >/dev/null
}
profile_controls::expire() {
    local saved policy now current checked expired
    profiles::valid_name "${1-}" || return 1
    saved=$(profile_controls::_read firewall) || return 1
    policy=$(jq -ce .policy <<<"$saved") || return 1
    current=$(profile_controls::snapshot firewall) || return 1
    if ! profile_controls::_host_matches "$saved" "$current"; then
        if profile_controls::_runtime_narrowed "$saved" "$current"; then
            policy=$(jq -c '.rules|=map(select(.expires_at==0))' <<<"$policy") || return 1
        else
            core::die 'Firewall policy changed outside OctoShield; expiry metadata was preserved for review and retry.'
            return 1
        fi
    fi
    now=$(date +%s) || return 1
    # Kernel deadlines already block new traffic. Remove only our matching
    # inert entries so cycles of short grants cannot exhaust the verifier.
    expired=$(jq -c --argjson now "$now" '.rules|=map(select(.expires_at>0 and .expires_at<=$now))' <<<"$policy") || return 1
    policy=$(jq -c --argjson expired "$expired" '.rules -= $expired.rules' <<<"$policy") || return 1
    profile_firewall::verify "$policy" "$PROFILE_ETC/ufw" || return 1
    checked=$(profile_controls::snapshot firewall) || return 1
    [[ $checked == "$current" ]] || {
        core::die 'Firewall policy changed during expiry verification; retrying on the next observation.'
        return 1
    }
    if jq -e '.rules|length>0' <<<"$expired" >/dev/null; then
        profile_firewall::temporary_apply "$expired" delete || return 1
        current=$(profile_controls::snapshot firewall) || return 1
        [[ $(jq -r .config <<<"$current") == "$(jq -r .config <<<"$checked")" ]] || return 1
        profile_firewall::verify "$policy" "$PROFILE_ETC/ufw" || return 1
    fi
    profile_controls::_record_firewall "$saved" "$current" "$policy"
}

profile_controls::_record_firewall() {
    local expected desired updated
    expected=$(profile_controls::_hash <<<"$2") || return 1
    desired=$(profile_controls::_hash <<<"$3") || return 1
    updated=$(jq -c --arg expected "$expected" --arg desired "$desired" --argjson observed "$2" --argjson policy "$3" \
        '.expected=$expected|.observed=$observed|.policy=$policy|.desired=$desired' <<<"$1") || return 1
    profile_controls::_write firewall "$updated"
}

# UFW's user rules cannot constrain arbitrary administrator before/after hooks.
# Refuse adoption when package-owned base rules were changed instead of silently
# reporting that an earlier unconditional ACCEPT is protected by default-deny.
profile_controls::_standard_ufw_hooks() {
    if [[ -e $(profile_controls::_directory)/firewall.json ]]; then
        # First adoption checked the vendor files before removing the four
        # discovery grants. Subsequent changes must match our recorded policy.
        profile_controls::conflict firewall
        return
    fi
    profile_controls::_verified_ufw_hooks stock
}

profile_controls::_verified_ufw_hooks() {
    local mode=$1 manifest name path vendor relative expected actual vendor_hash filtered_hash filtered
    # UFW installs these hooks through ucf/postinst, not dpkg Conffiles. Verify
    # their package-owned templates against dpkg's payload checksums, then compare
    # installed hooks to those verified templates. A modified vendor template
    # must never make an equally modified hook look like a safe factory default.
    manifest=$(dpkg-query --control-show ufw md5sums) || return 1
    for name in before.rules before6.rules after.rules after6.rules before.init after.init; do
        path="$PROFILE_ETC/ufw/$name"
        if [[ ! -e $path && ! -L $path ]]; then
            case "$name" in *.init) continue ;; esac
            core::die "UFW $name is missing; restore the installed package rules before continuing."
            return 1
        fi
        core::safe_file "$path" 1048576 || {
            core::die "UFW $name has unsafe ownership, permissions or file type."
            return 1
        }
        case "$name" in *.rules) relative="iptables/$name" ;; *) relative=$name ;; esac
        vendor="$PROFILE_SHARE/$relative"
        core::safe_file "$vendor" 1048576 || {
            core::die "The UFW vendor template for $name is missing or unsafe; reinstall ufw before profile adoption."
            return 1
        }
        expected=$(awk -v path="usr/share/ufw/$relative" '$2==path {print $1}' <<<"$manifest") || return 1
        [[ $expected =~ ^[a-f0-9]{32}$ ]] || {
            core::die "Package integrity data is missing for the UFW $name vendor template; reinstall ufw before profile adoption."
            return 1
        }
        vendor_hash=$(md5sum -- "$vendor") || return 1
        [[ ${vendor_hash%% *} == "$expected" ]] || {
            core::die "The UFW vendor template for $name differs from the installed package. Review it or reinstall ufw before profile adoption."
            return 1
        }
        actual=$(md5sum -- "$path") || return 1
        if [[ $mode == recognized && ($name == before.rules || $name == before6.rules) ]]; then
            filtered=$(profile_controls::_discovery_filter "$vendor") || return 1
            filtered_hash=$(md5sum <<<"$filtered") || return 1
            [[ ${actual%% *} != "${filtered_hash%% *}" ]] || continue
        fi
        [[ ${actual%% *} == "$expected" ]] || {
            core::die "UFW $name contains administrator changes. Profile switching will not overwrite or claim coverage of those rules."
            return 1
        }
    done
}

profile_controls::_expiry_ready() {
    local config=$1 now loaded enabled active
    now=$(date +%s) || return 1
    jq -e --argjson now "$now" 'any(.rules[]; .expires_at>$now)' <<<"$config" >/dev/null || return 0
    loaded=$(systemctl show --property=LoadState --value octoshield-status.service) || return 1
    enabled=$(systemctl show --property=UnitFileState --value octoshield-status.service) || return 1
    active=$(systemctl show --property=ActiveState --value octoshield-status.service) || return 1
    [[ $loaded == loaded && $enabled == enabled && $active == active ]] || {
        core::die 'Timed firewall permissions require the enabled, running OctoShield status service for profile status and expiry bookkeeping. The kernel enforces their deadlines. Start the service before applying temporary exceptions.'
        return 1
    }
}

profile_controls::_discovery_filter() {
    awk '
      $0=="-A ufw-before-input -p udp -d 224.0.0.251 --dport 5353 -j ACCEPT" {next}
      $0=="-A ufw-before-input -p udp -d 239.255.255.250 --dport 1900 -j ACCEPT" {next}
      $0=="-A ufw6-before-input -p udp -d ff02::fb --dport 5353 -j ACCEPT" {next}
      $0=="-A ufw6-before-input -p udp -d ff02::f --dport 1900 -j ACCEPT" {next}
      {print}
    ' "$1"
}

profile_controls::_restrict_discovery() {
    local name file content
    for name in before.rules before6.rules; do
        file="$PROFILE_ETC/ufw/$name"
        [[ -f $file && ! -L $file ]] || continue
        # Remove only exact package rules verified during first adoption. Do
        # not rewrite unrelated ICMP, DHCP, established, or loopback behavior.
        content=$(profile_controls::_discovery_filter "$file") || return 1
        core::write_file "$file" 0640 <<<"$content" || return 1
    done
}

# A reload/reboot intentionally drops runtime-only timed grants. Accept only
# this exact narrowing, with untouched disk policy and every other captured
# native chain unchanged. An unrelated external change remains a conflict.
profile_controls::_runtime_narrowed() {
    local saved=$1 current=${2-} permanent before after family
    jq -e '.observed|type=="object"' <<<"$saved" >/dev/null || return 1
    jq -e 'any(.policy.rules[]?; .expires_at>0)' <<<"$saved" >/dev/null || return 1
    [[ -n $current ]] || current=$(profile_controls::_firewall_snapshot) || return 1
    [[ $(jq -r .observed.config <<<"$saved") == "$(jq -r .config <<<"$current")" ]] || return 1
    before=$(jq -r .observed.status <<<"$saved" | awk '/^(Status:|Logging:|Default:|New profiles:)/') || return 1
    after=$(jq -r .status <<<"$current" | awk '/^(Status:|Logging:|Default:|New profiles:)/') || return 1
    [[ $before == "$after" ]] || return 1
    for family in ipv4 ipv6; do
        before=$(jq -r --arg family "$family" '.observed[$family]' <<<"$saved" | awk '!/^-A ufw6?-user-input /') || return 1
        after=$(jq -r --arg family "$family" '.[$family]' <<<"$current" | awk '!/^-A ufw6?-user-input /') || return 1
        [[ $before == "$after" ]] || return 1
    done
    permanent=$(jq -c '.policy|.rules|=map(select(.expires_at==0))' <<<"$saved") || return 1
    profile_firewall::verify "$permanent" "$PROFILE_ETC/ufw"
}

profile_controls::_firewall_verified() {
    local config=$1 status
    profile_firewall::defaults "$PROFILE_ETC/default/ufw" || return 1
    status=$(LC_ALL=C ufw status verbose) || {
        core::die 'The current UFW status could not be read after the firewall change.'
        return 1
    }
    [[ $status == 'Status: active'$'\n'* && $status == *'deny (incoming)'* && $status == *'allow (outgoing)'* &&
        ($status == *'deny (routed)'* || $status == *'disabled (routed)'*) ]] || {
        core::die 'UFW is inactive or its reported default policies do not match the selected firewall protection.'
        return 1
    }
    # "disabled (routed)" is a display of forwarding sysctls, not its DROP
    # policy. Prove both kernel families and their actual INPUT hooks instead.
    profile_firewall::verify "$config" "$PROFILE_ETC/ufw"
}

# Live findings remain visible even when a previous operation failed. This is
# an observation, never consent to reconcile fingerprints or clear its result.
profile_controls::firewall_observe() {
    local profile=$1 config observed reason state summary
    profiles::valid_name "$profile" || return 1
    config=$(profiles::get "$profile" firewall) || return 1
    if ! observed=$(LC_ALL=C ufw status verbose); then
        state=unknown
        summary='The current UFW state could not be read. No firewall changes were made.'
    elif [[ $observed == 'Status: inactive' ]]; then
        state=inactive
        summary='UFW is inactive. The selected firewall profile is not currently enforced.'
    elif [[ $observed != 'Status: active'$'\n'* ]]; then
        state=unknown
        summary='UFW returned an unrecognized state; inspect the native firewall.'
    elif ! reason=$(profile_controls::_firewall_verified "$config" 2>&1); then
        state=partial
        reason=$(LC_ALL=C tr -d '\000-\037\177' <<<"$reason") || return 1
        summary="${reason:0:700}"
        [[ -n $summary ]] || summary='The running UFW policy does not satisfy the selected firewall profile.'
    elif ! reason=$(profile_controls::_expiry_ready "$config" 2>&1); then
        state=partial
        summary='The native firewall matches, but temporary-permission status bookkeeping is unavailable. Review the OctoShield status service.'
    else
        state=active
        summary="Live UFW host-input permissions and default policies match $profile. Container forwarding is inspected separately."
    fi
    jq -cn --arg state "$state" --arg summary "$summary" '{state:$state,summary:$summary}'
}

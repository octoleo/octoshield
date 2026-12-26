#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Authenticated connection details and narrowly scoped NetworkManager changes.
# Never expose connection names, addresses or source paths through public status.
CONNECTIONS_SYS=/sys
CONNECTIONS_LIB=/usr/lib
PROFILE_RUN=/run
CONNECTIONS_DEADLINE=0

connections::validate() {
    case "${1-}" in
        list) [[ $# -eq 1 ]] || { [[ $# -eq 2 ]] && office::valid_uuid "$2"; } ;;
        reconcile) [[ $# -eq 1 ]] ;;
        connect | reconnect)
            [[ ($# -eq 2 && $1 == reconnect) || ($# -eq 3 && $3 =~ ^[a-f0-9]{64}$) ]] && office::valid_uuid "$2"
            ;;
        save)
            [[ $# -eq 6 && $3 =~ ^[a-f0-9]{64}$ ]] && office::valid_uuid "$2" &&
                [[ $4 =~ ^(true|false|keep|restore|accept)$ && $5 =~ ^(true|false|keep|restore|accept)$ && $6 =~ ^(stable|permanent|keep|restore|accept)$ && $4$5$6 != keepkeepkeep ]]
            ;;
        set)
            [[ $# -eq 4 ]] && office::valid_uuid "$2" || return 1
            case "$3" in
                autoconnect | discovery) [[ $4 == true || $4 == false ]] ;;
                mac) [[ $4 == stable || $4 == permanent ]] ;;
                *) return 1 ;;
            esac
            ;;
        *) return 1 ;;
    esac
}
connections::mutates() { [[ ${1-} != list ]]; }
connections::_run() {
    local seconds=6
    if ((CONNECTIONS_DEADLINE > 0)); then
        seconds=$((CONNECTIONS_DEADLINE - SECONDS))
        ((seconds > 0)) || return 124
        ((seconds <= 6)) || seconds=6
    fi
    core::timeout --foreground --kill-after=1s "${seconds}s" env LC_ALL=C "$@" 6>&- 8>&- 9>&- 2>/dev/null
}
connections::_get() { connections::_run nmcli --escape no -g "$2" connection show uuid "$1"; }
connections::_physical() {
    local interface=$1
    profiles::valid_interface "$interface" && [[ $interface != any && $interface != lo ]] || return 1
    [[ -e $CONNECTIONS_SYS/class/net/$interface/device && ! -d $CONNECTIONS_SYS/class/net/$interface/bridge ]]
}
connections::_active() {
    connections::_run nmcli --terse --escape no --fields UUID,DEVICE connection show --active
}
connections::_active_for() {
    local rows
    rows=$(connections::_active) || return 1
    awk -F: -v uuid="$1" '$1==uuid' <<<"$rows"
}
# A saved UUID can be reused on reconnect. The active path identifies this
# activation, and the service invocation changes on restart (including boot).
# Return only fully active links. A transition during inspection is ambiguous.
connections::_nm_instance() {
    connections::_run systemctl show --property=InvocationID --value NetworkManager.service
}
connections::activations() {
    local generation rows uuid device state path token
    generation=$(connections::_nm_instance) && [[ $generation =~ ^[0-9a-f]{32}$ && $generation != 00000000000000000000000000000000 ]] || return 1
    rows=$(connections::_run nmcli --terse --escape no --fields UUID,DEVICE,STATE,ACTIVE-PATH connection show --active) || return 1
    [[ $(connections::_nm_instance) == "$generation" ]] || return 1
    while IFS=: read -r uuid device state path; do
        [[ $state == activated && $path =~ ^/org/freedesktop/NetworkManager/ActiveConnection/[0-9]+$ ]] || continue
        office::valid_uuid "$uuid" || continue
        profiles::valid_interface "$device" || continue
        token=$(printf '%s\n' "$generation" "$uuid" "$device" "$path" | sha256sum) || return 1
        printf '%s %s %s\n' "$uuid" "$device" "${token%% *}"
    done <<<"$rows"
}

# Inspect each keyfile once per list. Review and save always read fresh evidence.
connections::_source_index() {
    local -n index=$1
    local uuid file directory examined=0 target=${2-}
    for directory in "$PROFILE_ETC/NetworkManager/system-connections" "$PROFILE_RUN/NetworkManager/system-connections" "$CONNECTIONS_LIB/NetworkManager/system-connections"; do
        [[ -d $directory && ! -L $directory ]] || continue
        for file in "$directory"/*; do
            ((CONNECTIONS_DEADLINE == 0 || SECONDS < CONNECTIONS_DEADLINE)) || return 124
            [[ -f $file && ! -L $file ]] || continue
            examined=$((examined + 1))
            ((examined <= 512 && ${#file} <= 1024)) || return 1
            [[ $(stat -c %s -- "$file") -le 1048576 ]] || continue
            uuid=$(awk '
                /^\[/ { connection=($0=="[connection]") }
                connection && /^[[:space:]]*uuid[[:space:]]*=/ {
                    value=$0; sub(/^[^=]*=/,"",value); gsub(/^[[:space:]]+|[[:space:]]+$/,"",value)
                    print value; exit
                }' "$file") || return 1
            office::valid_uuid "$uuid" || continue
            [[ -z $target || $uuid == "$target" ]] || continue
            index["$uuid"]=$(jq -ce --arg file "$file" '.+[$file]|select(length<=8)' <<<"${index[$uuid]:-[]}") || return 1
        done
    done
}
connections::_source_files() {
    local -A files=()
    connections::_source_index files "$1" || return 1
    printf '%s\n' "${files[$1]:-[]}"
}

# Hash only saved connection properties and private source contents. Neither
# credentials nor the inspected settings are emitted. Source hashes also bind
# secret changes, which nmcli deliberately hides from its regular display.
connections::_review_fingerprint() {
    local uuid=$1 settings sources file hash evidence
    settings=$(connections::_run nmcli --terse --fields connection,802-11-wireless,802-11-wireless-security,802-3-ethernet,802-1x,ipv4,ipv6,proxy connection show uuid "$uuid") || return 1
    ((${#settings} <= 262144)) || return 1
    settings=$(awk '!/^connection\.timestamp:/' <<<"$settings") || return 1
    sources=$(connections::_source_files "$uuid") || return 1
    evidence=$settings
    while IFS= read -r file; do
        hash=$(awk '/^\[/ {section=$0} section=="[connection]" && /^[[:space:]]*timestamp[[:space:]]*=/ {next} {print}' "$file" | sha256sum) || return 1
        evidence+=$'\n'"$file:${hash%% *}"
    done < <(jq -r '.[]' <<<"$sources")
    hash=$(printf '%s' "$evidence" | sha256sum) || return 1
    printf '%s\n' "${hash%% *}"
}
connections::_applied() {
    jq -cn --arg llmnr "$1" --arg mdns "$2" --arg mac "$3" --arg state "$4" --arg summary "$5" --argjson reconnect "${6:-false}" '{state:$state,summary:$summary,llmnr:$llmnr,mdns:$mdns,mac:$mac,reconnect:$reconnect}'
}
connections::_runtime() {
    local uuid=$1 interface=$2 expected=$3 device applied modes llmnr mdns mac desired_mac desired_llmnr desired_mdns index link property observed desired
    if [[ -z $interface ]]; then
        jq -cn '{state:"inactive",summary:"Saved settings will be used on the next connection."}'
        return
    fi
    profiles::valid_interface "$interface" && [[ $interface != any ]] || return 1
    device=$(connections::_run busctl --system --auto-start=no --json=short call org.freedesktop.NetworkManager /org/freedesktop/NetworkManager org.freedesktop.NetworkManager GetDeviceByIpIface s "$interface") || device='{}'
    device=$(jq -er '.data[0]|select(type=="string" and test("^/org/freedesktop/NetworkManager/Devices/[0-9]+$"))' <<<"$device" 2>/dev/null) || device=
    if [[ -z $device ]]; then
        jq -cn '{state:"unknown",summary:"Saved settings are available. Active settings could not be verified."}'
        return
    fi
    applied=$(connections::_run busctl --system --auto-start=no --json=short call org.freedesktop.NetworkManager "$device" org.freedesktop.NetworkManager.Device GetAppliedConnection u 0) || applied='{}'
    # Only selected non-secret properties are retained from GetAppliedConnection.
    modes=$(jq -ce '.data[0]|{uuid:.connection.uuid.data,llmnr:.connection.llmnr.data,mdns:.connection.mdns.data,mac:.["802-11-wireless"]["assigned-mac-address"].data}' <<<"$applied" 2>/dev/null) || modes='{}'
    if [[ $(jq -r '.uuid//""' <<<"$modes") != "$uuid" ]]; then
        jq -cn '{state:"unknown",summary:"The active connection changed or its applied settings are unavailable. Refresh before changing it."}'
        return
    fi
    llmnr=$(jq -r '.llmnr//""' <<<"$modes") mdns=$(jq -r '.mdns//""' <<<"$modes")
    mac=$(jq -r '.mac//""' <<<"$modes")
    desired_mac=$(jq -r '.mac//""' <<<"$expected")
    desired_llmnr=$(jq -r .llmnr <<<"$expected") desired_mdns=$(jq -r .mdns <<<"$expected")
    [[ $llmnr =~ ^(-1|[012])$ ]] || llmnr=''
    [[ $mdns =~ ^(-1|[012])$ ]] || mdns=''
    [[ $mac =~ ^[a-zA-Z0-9:-]{1,64}$ ]] || mac=''
    # An inherited discovery default is not evidence of an active mismatch.
    if [[ $desired_llmnr =~ ^[012]$ && -n $llmnr && $llmnr != "$desired_llmnr" ]] ||
        [[ $desired_mdns =~ ^[012]$ && -n $mdns && $mdns != "$desired_mdns" ]]; then
        connections::_applied "$llmnr" "$mdns" "$mac" pending 'Saved discovery settings differ from this active connection. Reconnect to activate them.' true
        return
    fi
    if [[ -n $desired_mac && -n $mac && $mac != "$desired_mac" ]]; then
        connections::_applied "$llmnr" "$mdns" "$mac" pending 'The saved Wi-Fi address policy differs from the active connection. Reconnect to activate it.' true
        return
    fi
    if [[ -n $desired_mac && -z $mac ]]; then
        connections::_applied "$llmnr" "$mdns" "$mac" unknown 'The active Wi-Fi address policy could not be verified.'
        return
    fi
    if [[ ! $desired_llmnr =~ ^[012]$ || ! $desired_mdns =~ ^[012]$ || -z $mdns || -z $llmnr ]]; then
        connections::_applied "$llmnr" "$mdns" "$mac" unknown 'NetworkManager discovery settings are inherited or unavailable.'
        return
    fi
    # Ask resolved for the link. Its object path encodes the interface index.
    if ! read -r index 2>/dev/null <"$CONNECTIONS_SYS/class/net/$interface/ifindex" || [[ ! $index =~ ^[1-9][0-9]{0,9}$ ]] ||
        ! link=$(connections::_run busctl --system --auto-start=no --json=short call org.freedesktop.resolve1 /org/freedesktop/resolve1 org.freedesktop.resolve1.Manager GetLink i "$index") ||
        ! link=$(jq -er 'select(.type=="o")|.data[0]|select(type=="string" and test("^/org/freedesktop/resolve1/link/[A-Za-z0-9_]+$"))' <<<"$link" 2>/dev/null); then
        connections::_applied "$llmnr" "$mdns" "$mac" unknown 'NetworkManager applied the saved settings. The DNS resolver link could not be verified.'
        return
    fi
    # "Allow discovery" is a ceiling. Ubuntu can limit either protocol
    # independently. A restriction on one must never hide exposure on the other.
    local limited='' extra='' unavailable=0
    for property in LLMNR MulticastDNS; do
        if [[ $property == LLMNR ]]; then desired=$llmnr; else desired=$mdns; fi
        case "$desired" in 0) desired=no ;; 1) desired=resolve ;; 2) desired=yes ;; *) desired=unknown ;; esac
        observed=$(connections::_run busctl --system --auto-start=no --json=short get-property org.freedesktop.resolve1 "$link" org.freedesktop.resolve1.Link "$property") || observed='{}'
        observed=$(jq -er 'select(.type=="s")|.data|select(IN("no","yes","resolve"))' <<<"$observed" 2>/dev/null) || observed=unknown
        case "$desired:$observed" in
            unknown:* | *:unknown) unavailable=1 ;;
            no:no | resolve:resolve | yes:yes) ;;
            yes:resolve | yes:no | resolve:no) limited+="${limited:+, }$property" ;;
            *) extra+="${extra:+, }$property" ;;
        esac
    done
    if [[ -n $extra ]]; then
        connections::_applied "$llmnr" "$mdns" "$mac" pending "Ubuntu allows more local discovery than saved ($extra)."
    elif ((unavailable)); then
        connections::_applied "$llmnr" "$mdns" "$mac" unknown 'NetworkManager applied the saved settings. DNS discovery could not be verified.'
    elif [[ -n $limited ]]; then
        connections::_applied "$llmnr" "$mdns" "$mac" verified "Ubuntu limits local discovery ($limited)."
    else
        connections::_applied "$llmnr" "$mdns" "$mac" verified 'Active settings and DNS discovery match the saved settings.'
    fi
}
# Both the editor and the recovery snapshot read these exact saved fields.
# Never include live observations or a network name in the snapshot.
connections::_settings() {
    local uuid=$1 type=$2 autoconnect llmnr mdns mac=''
    autoconnect=$(connections::_get "$uuid" connection.autoconnect) || return 1
    llmnr=$(connections::_get "$uuid" connection.llmnr) || return 1
    mdns=$(connections::_get "$uuid" connection.mdns) || return 1
    llmnr=${llmnr%% *} mdns=${mdns%% *}
    [[ $autoconnect == yes || $autoconnect == no ]] && [[ $llmnr =~ ^-?[0-9]$ && $mdns =~ ^-?[0-9]$ ]] || return 1
    case "$type" in wifi | 802-11-wireless) mac=$(connections::_get "$uuid" 802-11-wireless.cloned-mac-address) || return 1 ;; esac
    [[ $mac =~ ^[a-zA-Z0-9:-]*$ ]] || return 1
    jq -cn --arg uuid "$uuid" --arg type "$type" --arg autoconnect "$autoconnect" --arg llmnr "$llmnr" --arg mdns "$mdns" --arg mac "$mac" \
        '{uuid:$uuid,type:$type,autoconnect:$autoconnect,llmnr:$llmnr,mdns:$mdns,mac:$mac}'
}
connections::_link() {
    local uuid=$1 active_listing=$2 name type interface='' active=false lan=false addresses='[]' subnets='[]' observed address subnet row_uuid row_device
    type=$(connections::_get "$uuid" connection.type) || return 1
    case "$type" in wifi | 802-11-wireless | ethernet | 802-3-ethernet) ;; *) return 2 ;; esac
    name=$(connections::_get "$uuid" connection.id) || return 1
    while IFS=: read -r row_uuid row_device; do
        if [[ $row_uuid == "$uuid" ]] && profiles::valid_interface "$row_device" && [[ $row_device != any ]]; then
            interface=$row_device active=true
            break
        fi
    done <<<"$active_listing"
    if [[ $active == true ]]; then
        observed=$(connections::_run ip -j address show dev "$interface") || observed='[]'
        addresses=$(jq -c '[.[]?.addr_info[]?|select(.scope=="global")|(.local+"/"+(.prefixlen|tostring))]|unique' <<<"$observed") || addresses='[]'
        while IFS= read -r address; do
            subnet=$(profiles::network "$address") || continue
            subnets=$(jq -c --arg subnet "$subnet" '.+[$subnet]|unique' <<<"$subnets") || return 1
        done < <(jq -r '.[]' <<<"$addresses")
        if connections::_physical "$interface" && [[ $(jq length <<<"$subnets") -gt 0 ]]; then lan=true; fi
    fi
    jq -cn --arg uuid "$uuid" --arg type "$type" --arg name "$name" --arg interface "$interface" --argjson active "$active" \
        --argjson addresses "$addresses" --argjson subnets "$subnets" --argjson lan "$lan" '
        {uuid:$uuid,type:$type,name:($name|gsub("[\u0000-\u001f\u007f]";" ")|.[0:256]),interface:$interface,active:$active,
         addresses:$addresses,subnets:$subnets,lan_candidate:$lan}'
}
connections::_connection() {
    local uuid=$1 active_listing=$2 sources=${3-} active_known=true link interface record runtime
    link=$(connections::_link "$uuid" "$active_listing") || return "$?"
    interface=$(jq -r .interface <<<"$link") || return 1
    record=$(connections::_settings "$uuid" "$(jq -r .type <<<"$link")") || return 1
    if [[ -z $sources ]]; then sources=$(connections::_source_files "$uuid") || return 1; fi
    if [[ $active_listing == unavailable ]]; then
        active_known=false
        runtime='{"state":"unknown","summary":"Saved settings are readable, but active connections could not be inspected."}'
    else runtime=$(connections::_runtime "$uuid" "$interface" "$record") || return 1; fi
    jq -c --argjson runtime "$runtime" --argjson active_known "$active_known" --argjson link "$link" --argjson sources "$sources" \
        '.+$link+{runtime:$runtime,active_known:$active_known,source_files:$sources}' <<<"$record"
}
connections::_baseline() {
    local file
    file="$(profile_controls::_directory)/network.json"
    if [[ -e $file || -L $file ]]; then profile_controls::_read network; else printf 'null\n'; fi
}

# Bind a choice to the displayed connection and its own profile and comparison.
# Never expose the privileged native fingerprint or any shared file contents.
connections::_token() {
    local identity
    identity=$(jq -csSe '
        . as [$record,$document,$baseline] |
        $document.active.network as $profile |
        $document.profiles[$profile].network as $config |
        $record | .uuid as $uuid |
        [$profile, $config.autoconnect, $config.discovery, $config.connections[$uuid],
         [$baseline.before.connections[]?|select(.uuid==$uuid)][0],
         [($baseline.observed//$baseline.before).connections[]?|select(.uuid==$uuid)][0],
         .uuid, .name, .type, .active_known, .active, .interface,
         .autoconnect, .mdns, .llmnr, .mac, .source_files]' <<<"$1 $2 $3") || return 1
    profile_controls::_hash <<<"$identity"
}

# A cursor is the first UUID to include. Range comparisons use the same
# ordering as jq, independent of the order NetworkManager returns.
connections::list() {
    local LC_ALL=C cursor=${1-} next=''
    local listing active uuid item candidate result='[]' count=0 incomplete=false profile bytes token policy=null
    local baseline previous current config=null findings='[]' defaults document
    document=$(profiles::_read) || return 1
    profile=$(jq -er .active.network <<<"$document") || return 1
    config=$(jq -c --arg p "$profile" '.profiles[$p].network' <<<"$document") || return 1
    baseline=$(connections::_baseline) || return 1
    local CONNECTIONS_DEADLINE=$((SECONDS + 30))
    listing=$(connections::_run nmcli --terse --fields UUID connection show) || {
        core::die 'Saved connections could not be read. Check that NetworkManager is running.'
        return 1
    }
    listing=$(LC_ALL=C sort -u <<<"$listing") || return 1
    active=$(connections::_active) || {
        active=unavailable
        incomplete=true
    }
    local -A files=()
    connections::_source_index files || return 1
    while IFS= read -r uuid; do
        [[ -n $uuid ]] || continue
        office::valid_uuid "$uuid" || {
            incomplete=true
            continue
        }
        [[ $uuid < $cursor ]] && continue
        count=$((count + 1))
        if ((count > 128 || SECONDS >= CONNECTIONS_DEADLINE)); then
            next=$uuid
            break
        fi
        if item=$(connections::_connection "$uuid" "$active" "${files[$uuid]:-[]}"); then
            token=$(connections::_token "$item" "$document" "$baseline") || return 1
            candidate=$(jq -c --argjson item "$item" --arg token "$token" '.+[$item+{token:$token}]' <<<"$result") || return 1
            bytes=$(jq 'tojson|tojson|utf8bytelength' <<<"$candidate") || return 1
            if ((bytes > 40000)); then
                next=$uuid
                break
            fi
            result=$candidate
        elif [[ $? != 2 ]]; then incomplete=true; fi
    done <<<"$listing"
    if [[ $baseline != null ]]; then
        previous=$(jq -ce '.observed//.before' <<<"$baseline") || return 1
        defaults=$(profile_controls::_network_config) || return 1
        current=$(jq -cn --argjson connections "$result" --argjson config "$defaults" --argjson incomplete "$incomplete" \
            '{connections:$connections,config:$config,incomplete:$incomplete}') || return 1
        if [[ $profile != unmanaged ]]; then
            policy=$(profile_controls::_network_expected "$current" "$config" "$baseline") || return 1
        fi
        findings=$(profile_controls::_network_differences "$previous" "$current" "$policy") || return 1
        result=$(jq -c --argjson policy "$policy" --argjson findings "$findings" '
            INDEX($findings[] | select($policy!=null and .expected!=.saved and (.field|IN("autoconnect","discovery","mac"))); .uuid) as $review |
            map(.expected=($policy.connections[.uuid]//{}) | .review=($review[.uuid]!=null))' <<<"$result") || return 1
    fi
    # Keep all findings for one UUID together with its authenticated record.
    jq -cn --arg profile "$profile" --argjson connections "$result" --argjson incomplete "$incomplete" \
        --arg cursor "$cursor" --arg next "$next" --argjson findings "$findings" \
        --arg config "$PROFILE_ETC/NetworkManager/conf.d/90-octoshield.conf" '
        {kind:"connections",profile:$profile,connections:$connections,incomplete:$incomplete,
         cursor:$cursor,next_cursor:$next,findings:$findings,defaults_file:$config,
         notice:"A network name or subnet does not prove trust. Discovery and incoming firewall access are separate controls."}
        | until((.findings|length)<=256 and (tojson|tojson|utf8bytelength)<62000;
            ([.findings[].uuid,.connections[].uuid]|max) as $last
            | if ($last//"") <= $cursor then error("Connection record exceeds the response limit") else . end
            | .next_cursor=$last | .connections |= map(select(.uuid!=$last)) | .findings |= map(select(.uuid!=$last)))
        | if .next_cursor!="" then
            if .next_cursor <= $cursor then error("Connection inspection timed out")
            else .incomplete=true end
          else . end
        | .connections |= sort_by(.active|not)
        | .findings |= sort_by(.field|IN("autoconnect","discovery","mac")|not)'
}
connections::verify_runtime() {
    local snapshot=$1 active uuid interface record runtime state checked=0 pending=0 unknown=0
    local CONNECTIONS_DEADLINE=$((SECONDS + 20))
    active=$(connections::_active) || {
        status::result unknown 'Saved privacy policy matches; active connections could not be inspected.'
        return
    }
    while IFS=: read -r uuid interface; do
        [[ -n $uuid ]] || continue
        if ! office::valid_uuid "$uuid" || ! profiles::valid_interface "$interface" || [[ $interface == any ]]; then
            unknown=$((unknown + 1))
            continue
        fi
        record=$(jq -c --arg uuid "$uuid" '[.connections[]|select(.uuid==$uuid)][0]//empty' <<<"$snapshot") || return 1
        [[ -n $record ]] || continue
        checked=$((checked + 1))
        runtime=$(connections::_runtime "$uuid" "$interface" "$record") || runtime='{"state":"unknown"}'
        state=$(jq -r '.state//"unknown"' <<<"$runtime") || state=unknown
        case "$state" in verified) ;; pending) pending=$((pending + 1)) ;; *) unknown=$((unknown + 1)) ;; esac
    done <<<"$active"
    if ((pending)); then
        status::result partial 'Open Network privacy to review the active connection.'
    elif ((unknown)); then
        status::result unknown 'Saved settings match. Open Network privacy to check unverified active settings.'
    elif ((checked)); then
        status::result active 'Active connections meet the saved privacy settings.'
    else status::result active 'Saved privacy policy matches. No active Wi-Fi or Ethernet connection currently needs verification.'; fi
}
# Update only the fields this operation owns. In particular, an unrelated native
# edit must remain a conflict for a later whole-profile apply or restore.
connections::_record_setting() {
    local uuid=$1 patch=$2 before=$3 saved expected updated
    saved=$(profile_controls::_read network) || return 1
    expected=$(jq -c '.observed//.before' <<<"$saved") || return 1
    [[ $(profile_controls::_hash <<<"$expected") == "$(jq -r .expected <<<"$saved")" ]] || return 1
    updated=$(jq -c --arg uuid "$uuid" --argjson patch "$patch" --argjson before "$before" '
        ($before.connections|map(select(.uuid==$uuid))|first) as $original |
        if $original==null then error("Selected connection disappeared") else
        if all(.before.connections[]; .uuid!=$uuid) then .before.connections+=[$original]|.before.connections|=sort_by(.uuid) else . end |
        .observed=(.observed//.before) |
        if all(.observed.connections[]; .uuid!=$uuid) then .observed.connections+=[$original] else . end |
        .observed.connections|= (map(if .uuid==$uuid then .+$patch else . end)|sort_by(.uuid)) end' <<<"$saved") || return 1
    expected=$(jq -ce .observed <<<"$updated") || return 1
    profile_controls::_record_actual network "$expected" "$updated"
}

# Updating the comparison record is not evidence that the profile matches.
connections::_verify_profile() {
    [[ $1 != unmanaged ]] || return 0
    if profile_controls::verify_and_record network "$1" "$2"; then
        profiles::_result network applied 'Saved settings verified. Active settings are inspected separately.'
    elif [[ $? == 5 ]]; then
        profiles::_result network pending 'Some saved settings still differ from the network profile.'
    else
        return 1
    fi
}

connections::reconcile() {
    local saved current reviewed profile differences
    core::require_root || return 1
    controls::local_console || return 1
    local CONNECTIONS_DEADLINE=$((SECONDS + 30))
    saved=$(profile_controls::_read network) || {
        core::die 'No saved network baseline is available. Save a connection setting or apply a network profile first.'
        return 1
    }
    current=$(profile_controls::_network_snapshot) || return 1
    reviewed=$(jq -c '.observed//.before' <<<"$saved") || return 1
    if [[ $(profile_controls::_hash <<<"$current") == "$(jq -r .expected <<<"$saved")" ]]; then
        core::log 'Saved NetworkManager settings already match the last recorded state.'
        return 0
    fi
    differences=$(profile_controls::_network_differences "$reviewed" "$current") || return 1
    [[ $differences != '[]' ]] || return 0
    profile_controls::_network_changes "$differences" || return 1
    core::log 'Accepting records these current saved settings for future conflict checks. It does not apply a profile, reconnect, or replace the original recovery baseline. Restoring that baseline later can undo these external changes.'
    core::confirm 'Accept the displayed current network settings as reviewed?' || return 1
    CONNECTIONS_DEADLINE=$((SECONDS + 30))
    [[ $(profile_controls::_read network) == "$saved" && $(profile_controls::_network_snapshot) == "$current" ]] || {
        core::die 'Network settings changed during review. Review external changes again.'
        return 1
    }
    core::backup "$(profile_controls::_directory)/network.json" || return 1
    profile_controls::_record_actual network "$current" "$saved" || return 1
    profile=$(profiles::active network) || return 1
    connections::_verify_profile "$profile" "$current" || return 1
    core::record 'CONNECTION reconcile reviewed native settings' || return 1
    core::log 'Current saved network settings accepted. Original recovery baseline retained; no connection was changed.'
}

connections::set() {
    connections::validate set "$@" || return 2
    case "$2" in
        autoconnect) connections::_save "$1" '' "$3" keep keep ;;
        discovery) connections::_save "$1" '' keep "$3" keep ;;
        mac) connections::_save "$1" '' keep keep "$3" ;;
    esac
}

# Keep the authenticated editor bound to its selection. The legacy single-field
# CLI takes its first look here, immediately before the same confirmation.
connections::_check_token() {
    local token=$1 record=$2 document=$3 baseline
    [[ -n $token ]] || return 0
    baseline=$(connections::_baseline) || return 1
    [[ $(connections::_token "$record" "$document" "$baseline") == "$token" ]] || {
        core::die 'The connection or its effective profile has changed. Refresh and review this connection again.'
        return 1
    }
}

connections::_save() {
    local uuid=$1 token=$2 auto=$3 discovery=$4 mac=$5 active record profile document updated before after fingerprint
    local edits patch native_auto mode native_mac failed=0 now policy config baseline
    API_CHANGE_STARTED=false
    core::require_root || return 1
    controls::local_console || return 1
    local CONNECTIONS_DEADLINE=$((SECONDS + 30))
    active=$(connections::_active_for "$uuid") || return 1
    record=$(connections::_connection "$uuid" "$active") || {
        core::die 'Select a saved Wi-Fi or Ethernet connection and refresh its details.'
        return 1
    }
    if [[ $mac != keep ]] && ! jq -e '.type=="wifi" or .type=="802-11-wireless"' <<<"$record" >/dev/null; then
        core::die 'The private address setting applies to Wi-Fi connections only.'
        return 1
    fi
    document=$(profiles::_read) || return 1
    profile=$(jq -er .active.network <<<"$document") || return 1
    connections::_check_token "$token" "$record" "$document" || return 1
    fingerprint=$(connections::_review_fingerprint "$uuid") || return 1
    # The authenticated UUID and saved fields are sufficient for this edit.
    # A complete policy check belongs to the final readback.
    before=$(jq -ce 'select((.source_files|length)<=1) |
        {connections:[{uuid,type,autoconnect,llmnr,mdns,mac}]}' <<<"$record") || {
        core::die 'Multiple configuration files match this connection. Resolve the conflict in Ubuntu first.'
        return 1
    }
    # Only explicit edits and accepted Ubuntu values become exceptions.
    # Restore reads the same effective policy used by Apply, including any
    # deliberate exception already on this connection.
    baseline=$(connections::_baseline) || return 1
    if [[ $auto$discovery$mac =~ restore|accept && ($profile == unmanaged || $baseline == null) ]]; then
        core::die 'Review the effective network profile and its saved comparison before resolving a difference.'
        return 1
    fi
    edits=$(jq -ce --arg auto "$auto" --arg discovery "$discovery" --arg mac "$mac" '
        . as $saved | {autoconnect:$auto,discovery:$discovery,mac:$mac} |
        with_entries(select(.value!="keep" and .value!="restore") |
          if .value=="accept" then
            .value=(if .key=="autoconnect" then $saved.autoconnect=="yes"
              elif .key=="mac" and ($saved.mac|IN("stable","permanent")) then $saved.mac
              elif .key=="discovery" and $saved.mdns==$saved.llmnr and ($saved.mdns|IN("0","2")) then $saved.mdns=="2"
              else error("Cannot save a mixed or unknown setting as a profile exception") end)
          elif .key!="mac" then .value|=fromjson else . end)' <<<"$record") || return 1
    config=$(jq -ce --arg p "$profile" --arg id "$uuid" --argjson edits "$edits" '
        (.profiles[$p].network//{}) | if $edits=={} then . else .connections[$id]+=$edits end |
        select((.connections|length)<=128)' <<<"$document") || {
        core::die 'No more connection exceptions can be saved in this profile.'
        return 1
    }
    if [[ $baseline == null ]]; then baseline=$(jq -c '{before:.}' <<<"$before") || return 1; fi
    policy=$(profile_controls::_network_expected "$before" "$config" "$baseline") || return 1
    patch=$(jq -ce --arg id "$uuid" --arg a "$auto" --arg d "$discovery" --arg m "$mac" '
        .connections[$id] |
        {autoconnect,llmnr,mdns,mac} |
        if $a=="keep" then del(.autoconnect) else . end |
        if $d=="keep" then del(.llmnr,.mdns) else . end |
        if $m=="keep" then del(.mac) else . end |
        select(all(.[]; .!=null))' <<<"$policy") || return 1
    native_auto=$(jq -r .autoconnect <<<"$patch")
    mode=$(jq -r .mdns <<<"$patch")
    native_mac=$(jq -r .mac <<<"$patch")
    core::log "Connection $(jq -r .name <<<"$record") ($uuid). Effective profile: $profile."
    if [[ $auto$discovery$mac == *restore* ]]; then core::log 'Restore uses the effective preference without changing its inheritance.'; fi
    if [[ $profile != unmanaged && $edits != '{}' ]]; then core::log "Save these connection exceptions in $profile: $edits"; fi
    if [[ $auto != keep ]]; then
        core::log "Automatic connection: $(jq -r .autoconnect <<<"$record") → $native_auto. No reconnect is required."
    fi
    if [[ $discovery != keep ]]; then
        core::log "Local discovery: $(jq -r '"mDNS \(.mdns), LLMNR \(.llmnr)"' <<<"$record") → both $mode (0 off, 2 on)."
    fi
    if [[ $mac != keep ]]; then
        core::log "Private Wi-Fi address: $(jq -r .mac <<<"$record") → $native_mac."
    fi
    core::log 'Saving will not request a reconnect. Discovery and address changes take effect on the next activation.'
    core::confirm 'Save these connection choices and retain the recovery baseline?' || return 1
    CONNECTIONS_DEADLINE=$((SECONDS + 30))
    now=$(connections::_active_for "$uuid") || return 1
    [[ $(connections::_review_fingerprint "$uuid") == "$fingerprint" && $(profiles::_read) == "$document" && $now == "$active" ]] || {
        core::die 'Connection or profile settings changed during review. Refresh and try again.'
        return 1
    }
    if [[ -n $token ]]; then
        record=$(connections::_connection "$uuid" "$now") || return 1
        connections::_check_token "$token" "$record" "$document" || return 1
    fi
    # Read by the privileged API completion envelope.
    # shellcheck disable=SC2034
    API_CHANGE_STARTED=true
    core::backup "$(profile_controls::_directory)/network.json" || return 1
    profile_controls::_capture network || return 1
    if [[ $profile != unmanaged ]]; then
        core::backup "$CORE_STATE/profiles/state.json" || return 1
        profiles::_result network applying 'Saving connection-specific privacy settings.' || return 1
    fi
    profile_controls::_network_modify "$before" "{\"$uuid\":$patch}" || failed=1
    after=$(profile_controls::_network_snapshot) || failed=1
    if ! jq -e --arg uuid "$uuid" --argjson before "$before" --argjson patch "$patch" '
        def selected: [.connections[]|select(.uuid==$uuid)] | if length==1 then .[0] else error("Selected connection unavailable") end;
        selected == (($before|selected)+$patch)' <<<"$after" >/dev/null; then failed=1; fi
    if ((failed == 0)); then
        connections::_record_setting "$uuid" "$patch" "$before" || failed=1
    fi
    if ((failed == 0)) && [[ $profile != unmanaged && $edits != '{}' ]]; then
        if ! updated=$(profiles::_read | jq -ce --arg p "$profile" --argjson config "$config" '
            select(.active.network==$p) | .profiles[$p].network=$config') || ! profiles::_save "$updated"; then failed=1; fi
    fi
    if ((failed)); then
        if [[ $profile != unmanaged ]]; then profiles::_result network failed 'Connection change did not verify. Review its saved and active settings.' || :; fi
        core::die 'The connection change did not verify. No reconnect was attempted. Check its settings and saved recovery baseline.'
        return 1
    fi
    connections::_verify_profile "$profile" "$after" || return 1
    core::record "CONNECTION $uuid $profile $auto $discovery $mac" || return 1
    core::log 'Saved connection choices verified. No reconnect was requested.'
}

connections::_activate() {
    connections::validate "$@" || return 2
    local verb=$1 uuid=$2 token=${3-} active record before after interface document now
    API_CHANGE_STARTED=false
    core::require_root || return 1
    controls::local_console || return 1
    local CONNECTIONS_DEADLINE=$((SECONDS + 30))
    active=$(connections::_active) || return 1
    record=$(connections::_connection "$uuid" "$active") || return 1
    document=$(profiles::_read) || return 1
    connections::_check_token "$token" "$record" "$document" || return 1
    interface=$(jq -r .interface <<<"$record") || return 1
    if [[ $verb == connect ]]; then
        [[ -z $interface ]] || return 1
    else
        [[ -n $interface ]] || return 1
        [[ -z $token ]] || jq -e '.runtime.reconnect==true' <<<"$record" >/dev/null || return 1
    fi
    before=$(connections::_review_fingerprint "$uuid") || {
        core::die 'The saved connection could not be fully reviewed. Refresh before activation.'
        return 1
    }
    core::log "${verb^} $(jq -r .name <<<"$record") ($uuid) using its saved settings. This may interrupt downloads, calls and other network activity."
    core::confirm 'Activate this saved connection now?' || return 1
    CONNECTIONS_DEADLINE=$((SECONDS + 30))
    after=$(connections::_review_fingerprint "$uuid") || return 1
    now=$(connections::_active) || return 1
    [[ $before == "$after" && $now == "$active" && $(profiles::_read) == "$document" ]] || {
        core::die 'The saved connection changed during review. Refresh and review its new settings before activation.'
        return 1
    }
    if [[ -n $interface && -n $token ]]; then
        record=$(connections::_connection "$uuid" "$now") || return 1
        jq -e '.runtime.reconnect==true' <<<"$record" >/dev/null || return 1
    fi
    connections::_check_token "$token" "$record" "$document" || return 1
    # shellcheck disable=SC2034
    API_CHANGE_STARTED=true
    if [[ -n $interface ]]; then
        nmcli --wait 30 connection up uuid "$uuid" ifname "$interface" || return 1
    else
        nmcli --wait 30 connection up uuid "$uuid" || return 1
    fi
    CONNECTIONS_DEADLINE=$((SECONDS + 15))
    after=$(connections::_active) || return 1
    if [[ -n $interface ]]; then
        grep -Fxq "$uuid:$interface" <<<"$after" || return 1
    elif ! grep -q "^$uuid:." <<<"$after"; then
        core::die 'The requested connection was not observed active. Refresh connection details before retrying.'
        return 1
    fi
    core::record "CONNECTION $verb $uuid" || return 1
    core::log 'The connection is active. Check Network privacy for effective settings.'
}

connections::dispatch() {
    connections::validate "$@" || return 2
    case "$1" in
        list) connections::list "${2-}" ;;
        reconcile) connections::reconcile ;;
        set) connections::set "${@:2}" ;;
        save) connections::_save "${@:2}" ;;
        connect | reconnect) connections::_activate "$@" ;;
    esac
}

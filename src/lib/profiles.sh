#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Named policy documents are data, never shell input. Callers hold core::begin's
# operation lock for mutations; read paths do not create state or change policies.

profiles::valid_name() { [[ ${1-} =~ ^[a-z][a-z0-9-]{0,31}$ && $1 != unmanaged ]]; }
profiles::custom_name() {
    profiles::valid_name "$1" || return 1
    case "$1" in conference | public | office | home | legacy) return 1 ;; esac
}
profiles::valid_control() { case "${1-}" in firewall | usb | network | services | monitor) return 0 ;; *) return 1 ;; esac }
profiles::valid_transaction() { [[ ${#1} -le 40 && $1 =~ ^[0-9]{8}T[0-9]{6}Z-[1-9][0-9]*$ ]]; }
# Keep the existing profile save CSV order in one place. Both editors use
# these named fields, supplied with the authenticated profile inspection.
PROFILE_SETTINGS=(network.autoconnect network.discovery services.printing services.bluetooth services.ssh
    services.discovery services.samba services.remote_desktop monitor.enabled)
profiles::valid_key() {
    local key
    for key in "${PROFILE_SETTINGS[@]}"; do [[ $key != "${1-}" ]] || return 0; done
    return 1
}
profiles::valid_port() { [[ ${1-} =~ ^[1-9][0-9]{0,4}$ ]] && ((10#$1 <= 65535)); }
profiles::valid_ports() {
    local value=${1-} limit=${2:-32} port
    local -a ports=()
    local -A seen=()
    [[ ${#value} -le 191 && $value =~ ^[0-9]+(,[0-9]+)*$ ]] || return 1
    IFS=, read -r -a ports <<<"$value"
    ((${#ports[@]} <= limit)) || return 1
    for port in "${ports[@]}"; do
        profiles::valid_port "$port" && [[ -z ${seen[$port]-} ]] || return 1
        seen[$port]=1
    done
}
profiles::valid_source() {
    local value=${1-} address prefix part count=0 compressed=0
    local -a pieces=()
    [[ $value == any ]] && return 0
    address=${value%/*}
    prefix=${value##*/}
    if [[ $address == *:* ]]; then
        [[ $address =~ ^[a-fA-F0-9:]+$ && $address != *:::* ]] || return 1
        if [[ $value == */* ]]; then [[ $prefix =~ ^[0-9]{1,3}$ ]] && ((10#$prefix <= 128)) || return 1; fi
        if [[ $address == *::* ]]; then
            compressed=1
            [[ ${address#*::} != *::* ]] || return 1
        else
            [[ $address != :* && $address != *: ]] || return 1
        fi
        IFS=: read -r -a pieces <<<"$address"
        for part in "${pieces[@]}"; do
            [[ -z $part ]] && continue
            [[ $part =~ ^[a-fA-F0-9]{1,4}$ ]] || return 1
            count=$((count + 1))
        done
        ((compressed && count < 8 || !compressed && count == 8))
    else
        [[ $address =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
        if [[ $value == */* ]]; then [[ $prefix =~ ^[0-9]{1,2}$ ]] && ((10#$prefix <= 32)) || return 1; fi
        IFS=. read -r -a pieces <<<"$address"
        for part in "${pieces[@]}"; do ((10#$part <= 255)) || return 1; done
    fi
}
# Use one address expansion and mask for LAN selection and firewall comparison.
# LAN choices need an explicit nonzero prefix. Native firewall keys include
# the address family and retain zero masks for comparisons with "any".
profiles::network() {
    local source=$1 family=${2:-lan} address prefix part value=0 index bits number output=''
    local left right missing
    local -a octets=() groups=() leading=() trailing=()
    profiles::valid_source "$source" && [[ $source != any ]] || return 1
    address=${source%/*}
    if [[ $family == lan ]]; then
        [[ $source == */* ]] && ((10#${source##*/} > 0)) || return 1
    fi
    if [[ $address != *:* ]]; then
        [[ $family == 4 || $family == lan ]] || return 1
        prefix=32
        [[ $source != */* ]] || prefix=$((10#${source##*/}))
        IFS=. read -r -a octets <<<"$address"
        for part in "${octets[@]}"; do value=$(((value << 8) | 10#$part)); done
        if ((prefix == 0)); then value=0; else value=$((value & ((0xffffffff << (32 - prefix)) & 0xffffffff))); fi
        if [[ $family == lan ]]; then
            printf '%d.%d.%d.%d/%d\n' "$((value >> 24))" "$(((value >> 16) & 255))" "$(((value >> 8) & 255))" "$((value & 255))" "$prefix"
        else printf '4:%08x/%d\n' "$value" "$prefix"; fi
    elif [[ $family == 6 || $family == lan ]]; then
        prefix=128
        [[ $source != */* ]] || prefix=$((10#${source##*/}))
        if [[ $address == *::* ]]; then
            left=${address%%::*} right=${address#*::}
            [[ -z $left ]] || IFS=: read -r -a leading <<<"$left"
            [[ -z $right ]] || IFS=: read -r -a trailing <<<"$right"
            missing=$((8 - ${#leading[@]} - ${#trailing[@]}))
            groups=("${leading[@]}")
            for ((index = 0; index < missing; index++)); do groups+=(0); done
            groups+=("${trailing[@]}")
        else IFS=: read -r -a groups <<<"$address"; fi
        ((${#groups[@]} == 8)) || return 1
        bits=$prefix
        for part in "${groups[@]}"; do
            number=$((16#$part))
            if ((bits <= 0)); then
                number=0
            elif ((bits < 16)); then number=$((number & ((0xffff << (16 - bits)) & 0xffff))); fi
            if [[ $family == lan ]]; then
                printf -v part '%x' "$number"
                output+="${output:+:}$part"
            else printf -v output '%s%04x' "$output" "$number"; fi
            bits=$((bits - 16))
        done
        [[ $family == lan ]] || output="6:$output"
        printf '%s/%d\n' "$output" "$prefix"
    else return 1; fi
}
profiles::valid_interface() { [[ ${1-} == any || ${1-} =~ ^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,14}$ ]]; }
profiles::validate() {
    case "${1-}" in
        list) [[ $# -eq 1 ]] ;;
        show) [[ $# -eq 2 ]] && profiles::valid_name "$2" ;;
        delete) [[ $# -eq 2 ]] && profiles::custom_name "$2" ;;
        create)
            [[ $# -eq 3 || ($# -eq 4 && $4 == preferences) ]] &&
                profiles::custom_name "$2" && profiles::valid_name "$3" && [[ $3 != legacy ]]
            ;;
        save)
            [[ $# -eq 4 && $3 != "$4" ]] && profiles::valid_name "$2" &&
                [[ $3 =~ ^((true|false),){2}((enabled|disabled|baseline),){6}(true|false)$ &&
                    $4 =~ ^((true|false),){2}((enabled|disabled|baseline),){6}(true|false)$ ]]
            ;;
        apply) [[ $# -eq 2 || $# -eq 3 ]] && profiles::valid_name "$2" && { [[ $# -eq 2 ]] || profiles::valid_control "$3"; } ;;
        restore) [[ $# -eq 1 || $# -eq 2 ]] && { [[ $# -eq 1 ]] || profiles::valid_control "$2"; } ;;
        set)
            [[ $# -eq 4 || $# -eq 5 ]] && profiles::valid_name "$2" && profiles::valid_key "$3" || return 1
            local setting
            for setting in "${@:4}"; do
                if [[ $3 == services.* ]]; then
                    [[ $setting == enabled || $setting == disabled || $setting == baseline ]] || return 1
                else
                    [[ $setting == true || $setting == false ]] || return 1
                fi
            done
            ;;
        rule-add) [[ $# -eq 7 ]] && profiles::valid_name "$2" && profiles::valid_port "$3" && [[ $4 == tcp || $4 == udp ]] && profiles::valid_source "$5" && profiles::valid_interface "$6" && [[ $7 =~ ^(0|[1-9][0-9]{0,4})$ ]] && ((10#$7 <= 10080)) ;;
        rule-remove) [[ $# -eq 3 ]] && profiles::valid_name "$2" && [[ $3 =~ ^r[0-9]{1,16}-[0-9]{1,10}-[0-9]{1,5}$ ]] ;;
        *) return 1 ;;
    esac
}
profiles::mutates() { case "${1-}" in list | show) return 1 ;; *) return 0 ;; esac }
profiles::_defaults() {
    jq -cn '
      def p($name;$comfortable): {name:$name,firewall:{rules:[]},usb:{},network:{autoconnect:$comfortable,discovery:false},services:{printing:(if $comfortable then "baseline" else "disabled" end),bluetooth:(if $comfortable then "baseline" else "disabled" end),ssh:"disabled",discovery:"disabled",samba:"disabled",remote_desktop:"disabled"},monitor:{enabled:true}};
      {schema:1,global:"unmanaged",active:{firewall:"unmanaged",usb:"unmanaged",network:"unmanaged",services:"unmanaged",monitor:"unmanaged"},results:{},profiles:{conference:p("Conference";false),public:p("Public";false),office:p("Office";true),home:p("Home";true)}}'
}
profiles::_validate_document() {
    jq -e '
      def slug: type=="string" and test("^[a-z][a-z0-9-]{0,31}$");
      def control: .=="firewall" or .=="usb" or .=="network" or .=="services" or .=="monitor";
      def booleans($keys): type=="object" and (keys|sort)==($keys|sort) and all(.[];type=="boolean");
      def connection_override: type=="object" and length>=1 and (keys-["autoconnect","discovery","mac"]|length==0)
        and (if has("autoconnect") then (.autoconnect|type=="boolean") else true end)
        and (if has("discovery") then (.discovery|type=="boolean") else true end)
        and (if has("mac") then (.mac|IN("stable","permanent")) else true end);
      def network: type=="object" and (keys-["autoconnect","discovery","connections"]|length==0)
        and (.autoconnect|type=="boolean") and (.discovery|type=="boolean")
        and (if has("connections") then (.connections|type=="object" and length<=128 and all(to_entries[];
          (.key|test("^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$")) and (.value|connection_override))) else true end);
      def rule: type=="object" and ((keys-["group","activation"])|sort)==(["id","port","protocol","source","interface","expires_at"]|sort)
        and ((has("activation")|not) or (.activation|type=="string" and test("^[0-9a-f]{64}$")) and
          .expires_at>0 and .interface!="any" and .source!="any" and has("group"))
        and ((has("group")|not) or (.group|type=="string" and test("^g[0-9]{1,16}-[0-9]{1,10}-[0-9]{1,5}$")))
        and (.id|type=="string" and test("^r[0-9]{1,16}-[0-9]{1,10}-[0-9]{1,5}$"))
        and (.port|type=="number" and floor==. and .>=1 and .<=65535)
        and (.protocol=="tcp" or .protocol=="udp")
        and (.source|type=="string" and length<=64) and (.interface|type=="string" and length<=15)
        and (.expires_at|type=="number" and floor==. and .>=0 and .<=9007199254740991);
      .schema==1 and (.global|slug) and (.profiles|type=="object" and length>=1 and length<=64)
      and (.active|type=="object" and (keys|sort)==(["firewall","usb","network","services","monitor"]|sort) and all(.[];slug))
      and ((has("switch")|not) or (.global!="unmanaged" and (.switch|type=="object" and any(.[];.!="verified") and
        all(to_entries[];(.key|control) and (.value|IN("applying","verified","failed","unverified","skipped"))))))
      and (.results|type=="object" and all(to_entries[];(.key|control) and (.value|type=="object") and (.value.status|IN("applied","failed","unmanaged","pending","applying")) and (.value.message|type=="string" and length<=512)
        and ((.value|has("transaction")|not) or (.value.transaction|type=="string" and length<=40 and test("^[0-9]{8}T[0-9]{6}Z-[1-9][0-9]*$")))))
      and all(.profiles|to_entries[];(.key|slug) and .key!="unmanaged" and (.value|
        type=="object" and (keys|sort)==(["name","firewall","usb","network","services","monitor"]|sort)
        and (.name|type=="string" and length>=1 and length<=64 and (test("[\u0000-\u001f\u007f]")|not))
        and (.firewall|type=="object" and keys==["rules"] and (.rules|type=="array" and length<=256 and all(.[];rule) and (map(.id)|unique|length)==length
          and (group_by(.group//.id)|all(.[];length<=32 and (map([.protocol,.source,.interface,.expires_at,.activation])|unique|length)==1 and (map(.port)|unique|length)==length))))
        and (.usb|type=="object" and length==0) and (.network|network)
        and (.services|type=="object" and (keys|sort)==(["printing","bluetooth","ssh","discovery","samba","remote_desktop"]|sort) and all(.[];IN("enabled","disabled","baseline"))) and (.monitor|booleans(["enabled"]))))
      and (. as $root | all(.active[]; .=="unmanaged" or $root.profiles[.]!=null))
      and (.global=="unmanaged" or .profiles[.global]!=null)
    ' >/dev/null || return 1
}
profiles::_secure_file() {
    local path=$1 kind=${2:-file} metadata
    [[ ! -L $path ]] || return 1
    if [[ $kind == directory ]]; then [[ -d $path ]] || return 1; else [[ -f $path ]] || return 1; fi
    metadata=$(stat -c '%u:%a' -- "$path") || return 1
    if [[ $kind == directory ]]; then [[ $metadata == 0:700 ]]; else [[ $metadata == 0:600 ]]; fi
}
profiles::_read() {
    local file="$CORE_STATE/profiles/state.json" document source interface
    if [[ ! -e $file && ! -L $file ]]; then
        profiles::_defaults
        return
    fi
    if ! profiles::_secure_file "$CORE_STATE" directory || ! profiles::_secure_file "$CORE_STATE/profiles" directory || ! profiles::_secure_file "$file"; then
        core::die 'Profile state permissions or ownership are unsafe.'
        return 1
    fi
    [[ $(stat -c %s -- "$file") -le 1048576 ]] || return 1
    document=$(cat -- "$file") || return 1
    profiles::_validate_document <<<"$document" || {
        core::die 'Invalid profile state; nothing was changed.'
        return 1
    }
    while IFS=$'\t' read -r source interface; do
        profiles::valid_source "$source" && profiles::valid_interface "$interface" || return 1
    done < <(jq -r '.profiles[].firewall.rules[] | [.source,.interface]|@tsv' <<<"$document")
    printf '%s\n' "$document"
}
profiles::_save() {
    local document=$1 directory="$CORE_STATE/profiles" temporary LC_ALL=C
    # Include printf's newline in the same byte ceiling used by _read.
    (("${#document}" < 1048576)) || {
        core::die 'The profile data would exceed the storage limit. Remove unused rules or profiles first.'
        return 1
    }
    profiles::_validate_document <<<"$document" || return 1
    [[ ! -L $directory && ! -L $directory/state.json ]] || return 1
    install -d -m 0700 -o root -g root "$directory" || return 1
    temporary=$(mktemp "$directory/.state.XXXXXX") || return 1
    if ! printf '%s\n' "$document" >"$temporary" || ! chmod 0600 "$temporary" || ! chown root:root "$temporary" || ! mv -fT -- "$temporary" "$directory/state.json"; then
        rm -f -- "$temporary"
        return 1
    fi
}
profiles::state() { profiles::_read; }
profiles::get() {
    local document
    profiles::valid_name "${1-}" || return 1
    document=$(profiles::_read) || return 1
    jq -c --arg id "$1" --arg path "${2-}" '.profiles[$id] // error("Unknown profile") | if $path=="" then . else getpath($path|split(".")) end' <<<"$document"
}
profiles::active() {
    local document
    profiles::valid_control "${1-}" || return 1
    document=$(profiles::_read) || return 1
    jq -r --arg control "$1" '.active[$control]' <<<"$document"
}
# Use only the vendor/product ID and physical port from validated managed
# rules. Neither the inspection nor the copy preview needs a device hash.
profiles::_device_labels() {
    awk '/^allow / {if ($2!="id" || $6!="via-port") exit 1; gsub(/"/,"",$7); print "USB " $3 " on port " $7}'
}

# Show saved choices for the requested profile without loading live devices.
# No paths, device identifiers or native data are added to the public catalog.
profiles::_show() {
    local document=$1 profile=$2 units='[]' policy devices=null
    if declare -F profile_controls::_read >/dev/null; then
        units=$(profile_controls::_read services | jq -ce '.before.units') || units='[]'
    fi
    if declare -F usb::_profile_policy >/dev/null && policy=$(usb::_profile_policy "$profile" 2>/dev/null); then
        devices=$(profiles::_device_labels <<<"$policy") || return 1
        devices=$(jq -Rsc 'split("\n")|map(select(length>0))' <<<"$devices") || return 1
    fi
    jq -ce --arg p "$profile" --argjson units "$units" --argjson groups "${PROFILE_SERVICE_GROUPS:-null}" --argjson usb "$devices" --args '
        .active as $a | .profiles[$p] // error("Unknown profile") |
        def review($control; $items):
          "Saved for \($p) · Assigned profile: \($a[$control])\n" +
          (if $items==null then "Saved choices unavailable. Reopen this profile to retry."
           elif ($items|length)==0 then "No saved exceptions." else $items|join("\n") end);
        . + {id:$p,fields:$ARGS.positional,assigned:[$a|to_entries[]|select(.value==$p)|.key],
             usb_count:($usb|if .==null then null else length end),
             reviews:{usb:review("usb";$usb),network:review("network";
               [.network.connections//{}|to_entries[]|.key+" · "+(.value|to_entries|map(.key+"="+(.value|tostring))|join(", "))])},
             original:{services:([ $units[] |
               .unit as $unit | (first($groups|to_entries[]|select(.value[0]==$unit)|.key)//null) as $key
               | select($key!=null) | {key:$key,value:(.enabled+", "+.active)} ] | from_entries)}}' "${PROFILE_SETTINGS[@]}" <<<"$document"
}
profiles::public_status() {
    local document
    document=$(profiles::_read) || return 1
    jq -c '{schema,global,active,switch,results:(.results|map_values({status,message})),catalog:(.profiles|to_entries|map({
          id:.key,name:.value.name,autoconnect:.value.network.autoconnect,
          disabled:(.value.services|map(select(.=="disabled"))|length)})),
        overrides:(. as $root|.active|with_entries(select(.key!="monitor" and .value!=$root.global and $root.switch[.key]==null)))}' <<<"$document"
}
# For a new global switch the first applying record also saves the requested
# destination and marks future steps skipped. Their older results stay intact.
profiles::_result() {
    local control=$1 status=$2 message=$3 active=${4-} document transaction=${CORE_TRANSACTION:-}
    profiles::valid_transaction "$transaction" || transaction=
    document=$(profiles::_read) || return 1
    document=$(jq -c --arg c "$control" --arg s "$status" --arg m "$message" --arg a "$active" --arg t "$transaction" --arg step "${5-}" --arg start "${6-}" '
        if $start!="" then .global=$start|.switch=(.active|del(.monitor)|map_values("skipped")) else . end |
        .results[$c]=({status:$s,message:$m} + (if $t!="" then {transaction:$t} else {} end)) |
        if $a!="" then .active[$c]=$a else . end |
        if .switch then
          if $s=="unmanaged" or ($step=="verified" and $a!=.global) then del(.switch[$c])
          elif $step!="" then .switch[$c]=$step else . end |
          if all(.switch[]; .=="verified") then del(.switch) else . end
        else . end' <<<"$document") || return 1
    profiles::_save "$document"
}
profiles::_hook() {
    local action=$1 control=$2 profile=${3-}
    if [[ $control == usb ]]; then
        declare -F "usb::profile_$action" >/dev/null || {
            core::die 'USB profile support is unavailable.'
            return 1
        }
        "usb::profile_$action" "$profile"
    else
        "profile_controls::$action" "$control" "$profile" "${@:4}"
    fi
}
# A retry must not replay a verified step (especially USB or the firewall).
# Recheck its assignment and native policy. Runtime network observations remain
# separate: applying a saved profile does not reconnect an active connection.
profiles::_recheck() {
    local item=$1 profile=$2 observed
    # A later failed restore must remain visible even if a probe looks green.
    jq -e --arg c "$item" --arg p "$profile" '.active[$c]==$p and .results[$c].status=="applied"' <<<"$3" >/dev/null || return 1
    if [[ $item == usb ]]; then
        observed=$(usb::profile_status) || return 1
        jq -e --arg profile "$profile" '.verified==true and .profile==$profile' <<<"$observed" >/dev/null
    else
        observed=$(profile_controls::verify "$item" saved) || return 1
        jq -e --arg item "$item" '.state=="active" or ($item=="monitor" and .state=="inactive")' <<<"$observed" >/dev/null
    fi
}
profiles::_unchanged() {
    local profile=$1 target=$2 item=$3 current
    current=$(profiles::get "$profile") || return 1
    [[ $current == "$target" ]] || return 1
    # USB rechecks the reviewed device set and policy in profile_apply.
    [[ $item != usb ]] || return 0
    current=$(profile_controls::snapshot "$item") || return 1
    [[ $current == "$4" ]]
}
# Compare only the fields the user changed. Never turn a stale copy of an
# unrelated field, a permission or a connection exception into a new edit.
profiles::_edited() {
    jq -ce --arg p "$2" --arg before "$3" --arg after "$4" --args '
      def fields: split(",")|map(if .=="true" then true elif .=="false" then false else . end);
      $ARGS.positional as $keys |
      ($before|fields) as $old | ($after|fields) as $new |
      reduce range(0;$keys|length) as $i (.;
        ($keys[$i]|split(".")) as $path |
        if $old[$i]==$new[$i] then .
        elif (.profiles[$p]|getpath($path))!=$old[$i] then error("Saved preferences changed. Reopen this profile before editing again.")
        else .profiles[$p] |= setpath($path;$new[$i]) |
          if .active[$path[0]]==$p then
            .results[$path[0]]={status:"pending",message:"Saved preferences are waiting for application."}
          else . end
        end)' "${PROFILE_SETTINGS[@]}" <<<"$1"
}
profiles::_review_rules() {
    jq -r '.rules[] | "  Allow \(.protocol)/\(.port) from \(.source) on \(.interface), " +
        (if .expires_at==0 then "permanent." else
          "expires " + (.expires_at | try todateiso8601 catch "at the original deadline") + " or earlier on reload." end) +
          (if .activation then " Stop sharing on disconnect (cleanup can be delayed)." else "" end)' <<<"$1" >&2
}
profiles::apply() {
    local profile=$1 control=${2-} item reviewed target step outcome code summary start='' candidate config verb=Apply
    local monitor_review='' saved live
    local -a controls=() recheck=()
    local -A snapshots=()
    CORE_PARTIAL=false
    controls::local_console || return 1
    reviewed=$(profiles::_read) || return 1
    target=$(jq -ce --arg p "$profile" '.profiles[$p]' <<<"$reviewed") || return 1
    if [[ $control == save ]]; then
        verb='Save preferences and apply'
        candidate=$(profiles::_edited "$reviewed" "$profile" "$3" "$4") || return 1
        for item in network services monitor; do
            if jq -e --arg p "$profile" --arg c "$item" --argjson old "$target" '
                .active[$c]==$p and .profiles[$p][$c]!=$old[$c]' <<<"$candidate" >/dev/null; then
                controls+=("$item")
            fi
        done
        # Reuse the actual change set for the caller's post-save inspection.
        if ((${#controls[@]} <= 1)); then
            # shellcheck disable=SC2034
            PROFILE_SAVE_SCOPE=${controls[0]:-profiles}
        fi
        target=$(jq -ce --arg p "$profile" '.profiles[$p]' <<<"$candidate") || return 1
    elif [[ $control == services && $# == 3 ]]; then
        candidate=$(jq -ce --arg p "$profile" --arg g "$3" '
          select(.active.services==$p and (.profiles[$p].services|has($g))) |
          .profiles[$p].services[$g]="enabled"' <<<"$reviewed") || return 1
        target=$(jq -ce --arg p "$profile" '.profiles[$p]' <<<"$candidate") || return 1
        controls=(services)
        control=save
        verb="Enable $3 in"
    elif [[ $control == monitor && $# == 3 ]]; then
        # A collector toggle belongs to the current monitoring assignment.
        [[ $3 == true || $3 == false ]] || return 2
        candidate=$(jq -ce --arg p "$profile" --argjson value "$3" '
          select(.active.monitor==$p) | .profiles[$p].monitor.enabled=$value' <<<"$reviewed") || return 1
        target=$(jq -ce --arg p "$profile" '.profiles[$p]' <<<"$candidate") || return 1
        # Only a direct collector decision may replace a changed service state.
        # Bind it to both the live unit and the original recovery record.
        saved=$(profile_controls::_read monitor) || {
            core::die 'Cannot read the monitoring baseline. Check the collector in Settings.'
            return 1
        }
        snapshots[monitor]=$(profile_controls::snapshot monitor) || return 1
        monitor_review="$saved ${snapshots[monitor]}"
        controls=(monitor)
        control=save
        if [[ $3 == true ]]; then verb=Enable; else verb=Disable; fi
    elif [[ -n $control ]]; then
        controls=("$control")
    elif jq -e --arg p "$profile" '.global==$p and .switch!=null' <<<"$reviewed" >/dev/null; then
        for item in firewall usb network services monitor; do
            step=$(jq -r --arg c "$item" '.switch[$c]//""' <<<"$reviewed") || return 1
            case "$step" in
                '') continue ;; # Explicit individual assignment or restoration since the interruption.
                verified) recheck+=("$item") ;;
                *) controls+=("$item") ;;
            esac
        done
        core::log "Switch incomplete. Recheck completed controls and retry only the remaining steps in $profile."
    else
        controls=(firewall usb network services)
        start=$profile
    fi
    for item in "${recheck[@]}"; do
        profiles::_recheck "$item" "$profile" "$reviewed" || {
            core::die "Cannot confirm the earlier $item change. Review that control in $profile before retrying the switch."
            return 1
        }
    done
    for item in "${controls[@]}"; do
        config=$(jq -ce --arg c "$item" '.[$c]' <<<"$target") || return 1
        if [[ $item != usb && -z $monitor_review ]]; then snapshots[$item]=$(profile_controls::snapshot "$item") || return 1; fi
        profiles::_hook preflight "$item" "$profile" "$config" "$monitor_review" "${snapshots[$item]-}" || return
    done
    if ((${#controls[@]})); then
        if [[ -n $start ]]; then
            jq -r '.global as $g | .active|to_entries[] |
               select(.key!="monitor" and .value!=$g) |
               "Replace \(.key) override from \(.value)."' <<<"$reviewed" >&2 || return 1
        fi
        for item in "${controls[@]}"; do
            case "$item" in
                firewall)
                    core::log 'A firewall reload ends previous temporary permissions.'
                    profiles::_review_rules "$(jq -c .firewall <<<"$target")" || return 1
                    ;;
                network)
                    jq -r '.network.connections//{} | to_entries[] |
                        "  Exception for \(.key): " + (.value|to_entries|map(.key+"="+(.value|tostring))|join(", "))' <<<"$target" >&2 || return 1
                    ;;
            esac
        done
        if [[ -n $monitor_review ]]; then
            live=$(jq -er '.units[0] | select(.) | "\(.enabled), \(.active)"' <<<"${snapshots[monitor]}") || return 1
            core::confirm "$verb monitoring for $profile? This replaces the current service settings ($live), including external changes. The original recovery state is kept." || return 3
            profile_controls::conflict monitor "$monitor_review" || return 1
        else
            core::confirm "$verb the reviewed $profile settings to ${controls[*]}? Changes stop at the first failure." || return 3
        fi
    fi
    if [[ $(profiles::_read) != "$reviewed" ]]; then
        core::die 'The saved profile changed during review. No profile was applied; inspect and review again.'
        return 1
    fi
    if [[ $control == save ]]; then
        if [[ -n ${CORE_TRANSACTION:-} ]]; then core::backup "$CORE_STATE/profiles/state.json" || return 1; fi
        profiles::_save "$candidate" || return 1
        CORE_PARTIAL=true
        [[ $(profiles::_read) == "$candidate" ]] || return 5
        CORE_RESULT=profile_saved core::log "Saved profile $profile."
    fi
    # The operation lock cannot prevent native changes during confirmation.
    for item in "${recheck[@]}"; do
        profiles::_recheck "$item" "$profile" "$reviewed" || {
            core::die "The earlier $item change no longer verifies. Review it before retrying."
            return 1
        }
    done
    for item in "${controls[@]}"; do
        code=1
        if ! profiles::_unchanged "$profile" "$target" "$item" "${snapshots[$item]-}"; then
            core::die "The $item settings changed during review. Inspect them before retrying." || :
            [[ $control == save || $item != "${controls[0]}" ]] || return 1
        else
            step=''
            [[ -n $control ]] || step=applying
            profiles::_result "$item" applying 'Applying and verifying native policy.' '' "$step" "$start" || return 1
            start=''
            CORE_PARTIAL=true
            if profiles::_hook apply "$item" "$profile" ${monitor_review:+"$monitor_review"}; then
                # Saving existing preferences is not a new assignment. Keep
                # any outstanding global switch steps available for retry.
                [[ $control == save ]] || step=verified
                profiles::_result "$item" applied 'Native policy verified. Current runtime observations are shown separately.' "$profile" "$step" || return 1
                core::record "PROFILE $item $profile" || return 1
                continue
            else code=$?; fi
        fi
        outcome=failed
        ((code != 5)) || outcome=unverified
        step=''
        [[ -n $control ]] || step=$outcome
        profiles::_result "$item" failed "Application $outcome. Inspect the actual policy before retrying or restoring." '' "$step" || return 1
        if [[ $control == save ]]; then
            CORE_RESULT="failed_$item" core::log "Saved profile $profile, but could not apply $item. Inspect the saved preferences and retry the affected assignment."
        elif [[ -z $control ]]; then
            summary=$(profiles::_read | jq -r '.switch|to_entries|map(.key+" "+.value)|join(", ")') || return 1
            CORE_RESULT="failed_$item" core::log "Switch incomplete for $profile. $summary. Apply $profile again to review remaining work."
            core::record "Switch incomplete for $profile. $summary" || return 1
        fi
        return "$code"
    done
}
profiles::restore() {
    local control=${1-} item document result reviewed
    CORE_PARTIAL=false
    local -a controls=(firewall usb network services monitor)
    [[ -z $control ]] || controls=("$control")
    controls::local_console || return 1
    # Each control confirms its own concrete effects before writing. Only
    # Restore all needs a separate decision about the broader scope.
    if [[ -z $control ]]; then
        reviewed=$(profiles::_read) || return 1
        core::confirm 'Restore all managed controls? This can reduce protection. Earlier changes remain if a later step stops.' || return 3
        [[ $(profiles::_read) == "$reviewed" ]] || {
            core::die 'Profile assignments changed during review. Review the restoration again.'
            return 1
        }
    fi
    for item in "${controls[@]}"; do
        document=$(profiles::_read) || return 1
        result=$(jq -r --arg c "$item" '.results[$c].status//"unmanaged"' <<<"$document") || return 1
        # Focused connection edits also capture a baseline without adopting a
        # profile. Do not silently skip that recoverable native change.
        if [[ $(profiles::active "$item") == unmanaged && $result != failed && $result != applying &&
        ! -e $CORE_STATE/profiles/controls/$item.json && ! -L $CORE_STATE/profiles/controls/$item.json ]]; then
            [[ -z $control ]] && continue
            core::die "No original $item baseline is available. Review the activity record before retrying."
            return 1
        fi
        if profiles::_hook restore "$item"; then
            # Read by core::finish_change in the shared transaction handler.
            # shellcheck disable=SC2034
            CORE_PARTIAL=true
            profiles::_result "$item" unmanaged 'Restored the saved pre-profile baseline.' unmanaged || return 1
        else
            result=$?
            # A control may present a second, concrete baseline preview. Its
            # pre-mutation cancellation preserves the previous recorded result.
            ((result != 3)) || return 3
            if ((result == 5)); then
                profiles::_result "$item" failed 'Restoration could not be verified. Review the retained baseline.' || return 1
                return 5
            fi
            profiles::_result "$item" failed 'Baseline restoration failed or external changes require review.' || return 1
            return 1
        fi
    done
    if [[ -z $control ]]; then
        document=$(profiles::_read) || return 1
        document=$(jq -c '.global="unmanaged"|del(.switch)' <<<"$document") || return 1
        profiles::_save "$document" || return 1
    fi
}
profiles::expiry_due() {
    [[ $(profiles::active firewall) != unmanaged ]] || return 1
    profile_controls::expiry_due
}
# The caller owns the mutation lock. Only the last-applied policy is reconciled:
# pending edits must never acquire privileges because a timer happened to fire.
profiles::expire() {
    local document profile now
    profiles::expiry_due || return 0
    document=$(profiles::_read) || return 1
    profile=$(jq -r '.active.firewall' <<<"$document") || return 1
    now=$(date +%s) || return 1
    if profile_controls::expire "$profile"; then
        document=$(jq -c --arg p "$profile" --argjson now "$now" '.profiles[$p].firewall.rules |= map(select(.expires_at==0 or .expires_at>$now))' <<<"$document") || return 1
        profiles::_save "$document" || return 1
        profiles::_result firewall applied 'Expired firewall permissions were verified closed and reconciled; pending edits still require Apply.' "$profile"
    else
        profiles::_result firewall failed 'Firewall expiry verification or metadata reconciliation failed. Inspect the current policy.'
        return 1
    fi
}
# The caller holds the mutation lock. Review both stores together, then
# publish the profile only after its USB change can be undone on failure.
profiles::_edit_catalog() {
    local document=$1 command=$2 profile=$3 base=${4:-$3} scope=${5-} candidate prompt rules connections policy='' devices=0 current review
    if [[ $command == create ]]; then
        candidate=$(jq -ce --arg p "$profile" --arg b "$base" '
            select(.profiles[$p]==null and .profiles[$b]!=null and (.profiles|length)<64)
            | .profiles[$p]=.profiles[$b] | .profiles[$p].name=$p
            | .profiles[$p].firewall.rules |= map(select(.activation==null))' <<<"$document") || {
            core::die 'Profile already exists, base is missing, or profile limit reached.'
            return 1
        }
        if [[ $scope == preferences ]]; then
            candidate=$(jq -c --arg p "$profile" '.profiles[$p].firewall.rules=[]|del(.profiles[$p].network.connections)' <<<"$candidate") || return 1
            # Check only the new name for an orphaned or pending USB policy.
            base=$profile
        fi
        prompt="Create $profile from $base? Keep original deadlines and copy"
    else
        candidate=$(jq -ce --arg p "$profile" '
            select(.profiles[$p]!=null and (.profiles|length)>1 and .global!=$p and all(.active[];. != $p))
            | del(.profiles[$p])' <<<"$document") || {
            core::die 'Only an unused custom profile can be deleted. Check the active profile and individual assignments.'
            return 1
        }
        prompt="Delete $profile? This removes its settings and"
    fi
    # Preview exactly what is copied or removed, excluding non-transferable grants.
    if [[ $command == create ]]; then review=$candidate; else review=$document; fi
    rules=$(jq -r --arg p "$profile" '.profiles[$p].firewall.rules | length' <<<"$review") || return 1
    connections=$(jq -r --arg p "$profile" '.profiles[$p].network.connections | length' <<<"$review") || return 1
    if declare -F usb::profile_edit_policy >/dev/null; then
        policy=$(usb::profile_edit_policy "$profile" "$base") || return 1
        if [[ $scope == preferences && -n $policy ]]; then
            core::die 'USB rules already exist for this profile name.'
            return 1
        fi
        devices=$(awk '/^allow / {n++} END {print n+0}' <<<"$policy") || return 1
    fi
    if [[ $command == delete ]] || ((rules + devices + connections > 0)); then
        profiles::_review_rules "$(jq -c --arg p "$profile" '.profiles[$p].firewall' <<<"$review")" || return 1
        jq -r --arg p "$profile" '.profiles[$p].network.connections // {} | to_entries[] |
            "  Connection \(.key) " + (.value|to_entries|map(.key+"="+(.value|tostring))|join(", "))' <<<"$review" >&2 || return 1
        if ((devices)); then profiles::_device_labels <<<"$policy" >&2 || return 1; fi
        core::confirm "$prompt $rules firewall rules, $devices USB approvals and $connections connection exceptions. Other profiles stay unchanged." || return 3
    fi
    current=$(profiles::_read) || return 1
    [[ $current == "$document" ]] || {
        core::die 'Profiles changed during review. Refresh and choose the profile again.'
        return 1
    }
    if [[ -n ${CORE_TRANSACTION:-} ]]; then core::backup "$CORE_STATE/profiles/state.json" || return 1; fi
    if declare -F usb::profile_edit_policy >/dev/null; then
        current=$(usb::profile_edit_policy "$profile" "$base") || return 1
        [[ $current == "$policy" ]] || {
            core::die 'USB approvals changed during review. Review this profile again.'
            return 1
        }
    fi
    if [[ $scope != preferences ]] && declare -F usb::profile_edit_commit >/dev/null; then
        usb::profile_edit_commit "$profile" "$base" "$candidate" "$policy" || return
    else
        profiles::_save "$candidate" || return 1
    fi
    if ! current=$(profiles::_read) || [[ $current != "$candidate" ]]; then
        core::die 'The saved profile list could not be verified. Inspect it before retrying.' || :
        return 5
    fi
}
profiles::dispatch() {
    local command=${1-} document profile key value identifier now minutes current candidate
    profiles::validate "$@" || {
        core::die 'Invalid profile command or argument.'
        return 1
    }
    core::require_root || return 1
    document=$(profiles::_read) || return 1
    shift
    case "$command" in
        list) jq -c '.profiles|to_entries|map(.value+{id:.key})' <<<"$document" ;;
        show) profiles::_show "$document" "$1" ;;
        save) profiles::apply "$1" save "$2" "$3" ;;
        create | delete) profiles::_edit_catalog "$document" "$command" "$@" ;;
        set)
            profile=$1
            key=$2
            value=$3
            # The graphical editor supplies the previously inspected field.
            # An independent edit to a different field remains intact.
            current=$(jq -er --arg p "$profile" --arg k "$key" '.profiles[$p] // error("Unknown profile") | getpath($k|split(".")) | tostring' <<<"$document") || return 1
            if [[ $# == 4 && $current != "$4" ]]; then
                core::die "The $key setting in $profile changed. Inspect this profile before saving again."
                return 1
            fi
            [[ $key != services.* ]] || value=$(jq -cn --arg v "$value" '$v') || return 1
            candidate=$(jq -c --arg p "$profile" --arg k "$key" --argjson v "$value" '.profiles[$p] |= setpath($k|split(".");$v)' <<<"$document") || return 1
            [[ $(profiles::_read) == "$document" ]] || return 1
            profiles::_save "$candidate" || return 1
            if [[ $(profiles::_read) != "$candidate" ]]; then
                core::die "The saved setting in $profile could not be verified. Inspect that profile before retrying." || :
                return 5
            fi
            ;;
        rule-add)
            profile=$1
            minutes=$6
            profiles::get "$profile" >/dev/null || return 1
            now=$(date +%s) || return 1
            identifier="r$now-$$-$RANDOM"
            ((minutes == 0)) || minutes=$((now + minutes * 60))
            document=$(jq -c --arg p "$profile" --arg id "$identifier" --argjson port "$2" --arg proto "$3" --arg source "$4" --arg interface "$5" --argjson expires "$minutes" '.profiles[$p].firewall.rules += [{id:$id,port:$port,protocol:$proto,source:$source,interface:$interface,expires_at:$expires}]' <<<"$document") || return 1
            profiles::_save "$document" || return 1
            printf '%s\n' "$identifier"
            ;;
        rule-remove)
            jq -e --arg p "$1" --arg id "$2" '.profiles[$p]!=null and any(.profiles[$p].firewall.rules[];.id==$id)' <<<"$document" >/dev/null || return 1
            document=$(jq -c --arg p "$1" --arg id "$2" '.profiles[$p].firewall.rules |= map(select(.id!=$id))' <<<"$document") || return 1
            profiles::_save "$document"
            ;;
        apply) profiles::apply "$@" ;;
        restore) profiles::restore "$@" ;;
    esac
}

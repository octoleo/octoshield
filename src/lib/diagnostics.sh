#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Authenticated evidence. Never publish these paths, addresses or names in the
# public status cache. Read-only probes share the status deadline.

diagnostics::validate() {
    [[ $# -ge 2 && $# -le 4 && $1 == show ]] || return 1
    case "$2" in secure_boot | thunderbolt | disk_encryption | containers | forwarding | network | services) ;; *) return 1 ;; esac
    [[ $# -eq 2 || $3 =~ ^(0|[1-9][0-9]{0,3})$ ]] || return 1
    [[ $# -lt 4 || (($2 == containers || $2 == services) && $3 == 0 && $4 =~ ^[a-f0-9]{64}$) ]]
}

diagnostics::mutates() { return 1; }

diagnostics::_finding() {
    jq -cn --arg title "$1" --arg state "$2" --arg detail "$3" --arg source "${4-}" --arg action "${5-}" \
        '{title:$title,state:$state,detail:$detail,source:$source,action:$action}'
}

diagnostics::_document() {
    local topic=$1 title=$2 summary=$3 findings=$4
    jq -c --arg topic "$topic" --arg title "$title" --arg summary "$summary" --argjson offset "${DIAGNOSTICS_OFFSET:-0}" '
        def clean($size): tostring | gsub("[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f]"; " ")
            | if length > $size then .[:$size]+"…" else . end;
        {kind:"diagnostics",topic:$topic,title:$title,summary:$summary,offset:$offset,total:length,
         findings:[.[$offset:$offset+20][] | {title:(.title|clean(100)),state:.state,
             detail:(.detail|clean(480)),source:(.source|clean(300)),action:(.action|clean(480))}
             + (if (.service_token? | type)=="string" and (.service_token | test("^[a-f0-9]{64}$")) then {service_token} else {} end)
             + (if (.container_id? | type)=="string" and (.container_id | test("^[a-f0-9]{64}$")) then {container_id:.container_id,fix:(.fix//"")} else {} end)]}
        | until((tojson|utf8bytelength)<23900 or (.findings|length)==0; .findings=.findings[:-1])
        | (.offset+(.findings|length)) as $end | .truncated=($end < .total)
        | if .truncated then .next_offset=$end else . end' <<<"$findings"
}

diagnostics::_storage_finding() {
    local target=$1 observed source state detail backing
    observed=$(status::storage_probe "$target") || observed='{"state":"unknown","summary":"Storage inspection failed."}'
    source=$(jq -r '.source//"Source unavailable"' <<<"$observed") || return 1
    state=$(jq -r '.state//"unknown"' <<<"$observed") || return 1
    detail=$(jq -r '.summary//"Unable to verify this storage."' <<<"$observed") || return 1
    backing=$(jq -r '[.backing[:8][]? | .name+" ("+.type+")"] | join(" → ")' <<<"$observed") || return 1
    [[ -z $backing ]] || detail="Observed ancestry: $backing. $detail"
    diagnostics::_finding "$target" "$state" "$detail" "$source" 'Review the mount and its backing-device chain. OctoShield does not convert, repartition or encrypt existing storage.'
}

diagnostics::disk_encryption() {
    local findings='[]' item target swaps name type observed source state detail
    for target in / /home; do
        item=$(diagnostics::_storage_finding "$target") || return 1
        findings=$(jq -cn --argjson existing "$findings" --argjson item "$item" '$existing+[$item]') || return 1
    done
    item=$(diagnostics::_finding 'Boot and other storage' unknown 'Boot/EFI partitions, additional disks, filesystem-native encryption and multi-device filesystem coverage need separate review. A boot password is not used as proof by this inspection.' '/boot; /boot/efi; /etc/crypttab; /etc/fstab' 'Check each mounted data volume. Keep the verified root result separate from unchecked coverage.') || return 1
    findings=$(jq -cn --argjson existing "$findings" --argjson item "$item" '$existing+[$item]') || return 1
    if swaps=$(status::run swapon --show --json --output NAME,TYPE) && jq -e '.swapdevices|type=="array"' <<<"$swaps" >/dev/null; then
        while IFS=$'\t' read -r name type; do
            [[ -n $name ]] || continue
            if [[ $type == file && $name == /* ]]; then
                observed=$(status::storage_probe "$name") || observed='{}'
            elif [[ $name == /dev/* ]]; then
                observed=$(status::storage_source_probe "$name") || observed='{}'
            else
                observed='{}'
            fi
            source=$(jq -r --arg name "$name" '.source//$name' <<<"$observed") || return 1
            state=$(jq -r '.state//"unknown"' <<<"$observed") || return 1
            detail=$(jq -r '.summary//"Swap backing storage could not be verified. The root result does not certify this device."' <<<"$observed") || return 1
            item=$(diagnostics::_finding 'Active swap' "$state" "$detail" "$source" 'Review swap and hibernation together before changing either. This inspection changes neither.') || return 1
            findings=$(jq -cn --argjson existing "$findings" --argjson item "$item" '$existing+[$item]') || return 1
        done < <(jq -r '.swapdevices[:12][] | [.name,.type] | @tsv' <<<"$swaps")
        if [[ $(jq '.swapdevices|length' <<<"$swaps") == 0 ]]; then
            item=$(diagnostics::_finding 'Swap' active 'No active swap devices were reported.' '' '') || return 1
            findings=$(jq -cn --argjson existing "$findings" --argjson item "$item" '$existing+[$item]') || return 1
        fi
    else
        item=$(diagnostics::_finding 'Swap' unknown 'Active swap could not be inspected.' '/etc/fstab; /etc/crypttab' 'Check the storage tools and permissions, then refresh this inspection.') || return 1
        findings=$(jq -cn --argjson existing "$findings" --argjson item "$item" '$existing+[$item]') || return 1
    fi
    diagnostics::_document disk_encryption 'Storage encryption evidence' 'Confirmed encryption and unchecked storage are shown separately. These checks do not change any disk.' "$findings"
}

diagnostics::containers() {
    local snapshot findings summary container match=''
    if ! snapshot=$(status::docker_snapshot); then
        findings=$(diagnostics::_finding 'System Docker inspection unavailable' unknown 'Only an already running local system Docker daemon is inspected. Passive checks never start Docker. Rootless Docker, other runtimes and virtual machines require their own inspection.' '/run/docker.sock; docker.service' 'Verify that your intended daemon is running and the Docker client is installed, then refresh. A missing inspection is not evidence of exposure.' | jq -sc .) || return 1
        diagnostics::_document containers 'Docker published ports' 'The system Docker inspection is unavailable.' "$findings"
        return
    fi
    # An alert identifies the service even after Compose replaces its container.
    # Never substitute an unrelated service when the target disappeared.
    if [[ -n ${DIAGNOSTICS_TARGET:-} ]]; then
        while IFS= read -r container; do
            if [[ $(status::service_token "$container") == "$DIAGNOSTICS_TARGET" ]]; then
                match=$(jq -r .id <<<"$container") || return 1
                break
            fi
        done < <(jq -c '.containers[]' <<<"$snapshot")
        if [[ -z $match ]]; then
            diagnostics::_document containers 'Docker published ports' 'The selected service is no longer in the running inventory. Inspect all services to refresh.' '[]'
            return
        fi
    fi
    summary=$(status::docker_summary <<<"$snapshot" | jq -r .summary) || return 1
    findings=$(jq -c --arg match "$match" '
        def loopback: . == "::1" or test("^127\\.([0-9]{1,3}\\.){2}[0-9]{1,3}$");
        def compose: (.project//"")!="" and (.service//"")!="";
        def supported: (.project|test("^[a-z0-9][a-z0-9_-]{0,63}$")) and (.service|test("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$"))
            and (.files|length<=2048) and (.files|split(",")|length<=4 and all(.[]; startswith("/") and (test("[[:cntrl:]]")|not)));
        def address: if contains(":") then "["+.+"]" elif .=="" then "all addresses" else . end;
        (.version|split(".")[0]|tonumber? // 0) as $major |
        [ .containers | group_by(if compose then [.project,.service] else [.id] end)[] |
          select($match=="" or any(.[]; .id==$match)) |
          .[0] as $c |
          (length==1 and ($c|compose) and ($c|supported) and $major>=28) as $can_review |
          {title:($c|if compose then .project+" / "+.service else .name|ltrimstr("/") end),
           source:(if $c.files!="" then "Compose files reported by Docker: "+$c.files else "No Compose source was reported. Container: "+$c.id end)} as $service |
          if any(.[]; .mode=="host") then
            $service + {state:"unknown",detail:"Host networking uses host sockets directly. Published-port inspection cannot establish who can connect.",action:"Review the application listen address. Keep required forwarding and routing intact."}
          else
            [.[] | .ports | to_entries[] | .key as $port | (.value//[])[] |
              {broad:(.HostIp|loopback|not),binding:((.HostIp|address)+":"+.HostPort+" → "+$port)}] | unique | sort_by(.broad|not) |
            if length==0 then
                $service + {state:"active",detail:"No host port mappings were reported. Other containers may still connect on shared networks.",action:"Review direct routing if stronger isolation is needed."}
            else any(.[]; .broad) as $broad |
                $service + {container_id:$c.id,fix:(if $broad and $can_review then "localize" else "" end),
                 state:(if $broad then "partial" else "active" end),
                 detail:((if $broad then "Published beyond localhost. External reachability depends on routing and filtering. " else "Published on localhost. Direct routing still needs separate review. " end) + (map(.binding)|join(", "))),
                 action:(if ($broad|not) then "Keep these local bindings and check network routing."
                    elif $can_review then "Check the Compose source as your normal user before restricting this service. Review any clients that need remote access."
                    else "No supported single-service Compose repair was established. Use the original launcher to bind published ports to loopback. Preserve required routing, volumes and outbound connections." end)}
            end
          end
        ] | sort_by(if .state=="partial" then 0 elif .state=="unknown" then 1 else 2 end,.title)' <<<"$snapshot") || return 1
    if [[ -n $match ]]; then
        diagnostics::_document containers 'Selected Docker service' 'Showing the service from this notification. Inspect Docker ports again to see all services.' "$findings"
        return
    fi
    findings=$(jq -cs '.[0] as $services | .[1] |
        $services + [{title:("Docker Engine " + .version),state:(if (((.version|split(".")[0]|tonumber?)//0)>=28) then "active" else "unknown" end),
              detail:"Versions before 28 can allow nearby hosts to reach localhost-published ports. Rootless daemons, other runtimes and virtual machines are outside this inspection.",source:"Local Docker daemon version",action:"Use a supported current Docker Engine before relying on localhost publishing. No daemon upgrade or restart is performed here."}]
          + [.networks[] | {title:("Container network " + .id[0:12]),state:(if .driver=="bridge" and ((.options["com.docker.network.bridge.gateway_mode_ipv4"]//"nat")=="nat") and ((.options["com.docker.network.bridge.gateway_mode_ipv6"]//"nat")=="nat") and ((.options["com.docker.network.bridge.trusted_host_interfaces"]//"")=="") then "active" else "unknown" end),detail:("Driver: " + .driver + ". Options: " + (.options|tojson)),source:"Docker network inspect",action:"Review direct routing and gateway settings. Preserve Docker NAT, outbound connectivity and required forwarding. Do not turn Docker firewall management off."}]
          + [{title:"Discovery and incoming access",state:"unknown",detail:"Stopping discovery broadcasts does not close a listening port. Normal UFW host rules may not filter Docker forwarded traffic.",source:"Docker networks; service discovery configuration",action:"Use local bindings for local development. LAN sharing needs a separately verified forwarding policy; a UFW host allowance does not establish Docker protection."}]
        ' <<<"$findings $snapshot") || return 1
    diagnostics::_document containers 'Docker published ports and sources' "$summary" "$findings"
}

diagnostics::forwarding() {
    local findings='[]' item ipv4=unknown ipv6=unknown links rules path line count=0
    [[ ! -r $STATUS_PROC/sys/net/ipv4/ip_forward ]] || read -r ipv4 <"$STATUS_PROC/sys/net/ipv4/ip_forward"
    [[ ! -r $STATUS_PROC/sys/net/ipv6/conf/all/forwarding ]] || read -r ipv6 <"$STATUS_PROC/sys/net/ipv6/conf/all/forwarding"
    item=$(diagnostics::_finding 'Kernel forwarding' unknown "IPv4: $ipv4; IPv6: $ipv6. Forwarding is normal for Docker and many virtual-machine networks; it does not establish an unwanted open path." '/proc/sys/net/ipv4/ip_forward; /proc/sys/net/ipv6/conf/all/forwarding' 'Review the runtime and packet-filtering policy. Do not disable forwarding merely to clear an indicator.') || return 1
    findings=$(jq -cn --argjson item "$item" '[$item]') || return 1
    if links=$(status::run ip -json -details link show) && jq -e 'type=="array"' <<<"$links" >/dev/null; then
        item=$(diagnostics::_finding 'Network interfaces' unknown "$(jq -r '[.[:20][] | .ifname + " (" + (.linkinfo.info_kind//.link_type//"unknown") + ")"] | join(", ")' <<<"$links")" 'Live kernel network interfaces' 'Bridges, virtual Ethernet and tunnels identify paths to inspect. Their existence alone is not a vulnerability.') || return 1
        findings=$(jq -cn --argjson existing "$findings" --argjson item "$item" '$existing+[$item]') || return 1
    fi
    # Only the relevant settings are read. Never display full configuration files.
    for path in "$STATUS_ETC/sysctl.conf" "$STATUS_ETC"/sysctl.d/*.conf /run/sysctl.d/*.conf /usr/local/lib/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf; do
        [[ -f $path && ! -L $path && -r $path ]] || continue
        line=$(awk '/^[[:space:]]*(-?net[.\/]ipv4[.\/]ip_forward|-?net[.\/]ipv6[.\/]conf[.\/]all[.\/]forwarding)[[:space:]]*=/ {print NR ": " $0}' "$path" | head -c 400) || continue
        [[ -n $line ]] || continue
        item=$(diagnostics::_finding 'Persistent forwarding setting' unknown "$line" "$path" 'A contributor, not proof that this file set the current value. Precedence and runtime changes still apply; review before editing.') || return 1
        findings=$(jq -cn --argjson existing "$findings" --argjson item "$item" '$existing+[$item]') || return 1
        count=$((count + 1))
        ((count < 10)) || break
    done
    if rules=$(status::run nft list ruleset); then
        item=$(diagnostics::_finding 'nftables forwarding structure' unknown "$(awk '/hook forward|policy (drop|accept)|chain (FORWARD|DOCKER-USER)/ {print}' <<<"$rules" | head -c 450)" 'Live nftables ruleset' 'Chain declarations are evidence, not complete reachability proof. Identify the actual Docker firewall backend before restricting it.') || return 1
    elif rules=$(status::run iptables -S FORWARD); then
        item=$(diagnostics::_finding 'IPv4 forwarding policy' unknown "${rules:0:450}" 'Live iptables FORWARD chain' 'Check IPv6 and other chains separately. Preserve established connections and container outbound traffic when restricting ingress.') || return 1
    else
        item=$(diagnostics::_finding 'Forwarding filters' unknown 'The active forwarding rules could not be inspected.' 'nftables / iptables' 'Check the active firewall inspection client and permissions, then refresh. Do not assume the path is blocked or exposed.') || return 1
    fi
    findings=$(jq -cn --argjson existing "$findings" --argjson item "$item" '$existing+[$item]') || return 1
    diagnostics::_document forwarding 'Forwarding paths and configuration' 'Exposure depends on interfaces, routes and filtering. The current forwarding value does not identify the process that set it.' "$findings"
}

diagnostics::secure_boot() {
    local observed findings
    observed=$(status::secure_boot) || return 1
    findings=$(diagnostics::_finding 'UEFI Secure Boot' "$(jq -r .state <<<"$observed")" "$(jq -r .summary <<<"$observed") This reports the current firmware boot state only. It cannot verify disk encryption or the integrity of every installed program." 'UEFI firmware and mokutil --sb-state' 'Check firmware settings and signed boot support before changing this setting. Keep a recovery method available.' | jq -sc .) || return 1
    diagnostics::_document secure_boot 'Secure Boot' 'This read-only check makes no firmware changes.' "$findings"
}

diagnostics::thunderbolt() {
    local observed findings
    observed=$(status::thunderbolt) || return 1
    findings=$(diagnostics::_finding 'Thunderbolt and USB4' "$(jq -r .state <<<"$observed")" "$(jq -r .summary <<<"$observed") Only domains visible to this kernel are checked. DMA protection does not verify the identity of connected peripherals." '/sys/bus/thunderbolt/devices/ — security and iommu_dma_protection' 'Review device authorization in system settings and DMA protection in firmware. Ordinary USB approvals are separate.' | jq -sc .) || return 1
    diagnostics::_document thunderbolt 'Thunderbolt and USB4' 'This inspection changes no device authorizations.' "$findings"
}

diagnostics::network() {
    local report findings summary
    report=$(connections::list) || return 1
    findings=$(jq -c '
        (.connections|INDEX(.uuid)) as $known |
        [ .findings[] as $f |
          {title:((if $f.uuid=="" then "Shared NetworkManager configuration" else ($known[$f.uuid].name//$f.uuid) end)
            +" · "+({autoconnect:"Automatic connection",discovery:"Local discovery",mac:"Wi-Fi MAC address"}[$f.field]//$f.field)),
           state:"partial",detail:(.profile+" expects "+$f.expected+". Ubuntu has "+$f.saved+"."),
           source:(if $f.uuid=="" then .defaults_file else $f.uuid end),
           action:"Open Connection privacy to review the difference. Changes never trigger an automatic reconnect."}]
        + [.connections[] | select(.active) | {title:.name,state:(if .runtime.state=="verified" then "active" else "unknown" end),detail:.runtime.summary,
            source:.uuid,action:"Review saved preferences separately from active settings in Connection privacy."}]' <<<"$report") || return 1
    summary=$(jq -r 'if .incomplete then "Inspection incomplete. Refresh Connection privacy before drawing conclusions."
        elif (.findings|length)>0 then "Review saved differences first. Active connection checks follow."
        else "No recorded differences found. An unmanaged connection may have no comparison record." end' <<<"$report") || return 1
    diagnostics::_document network 'Connection privacy' "$summary" "$findings"
}

diagnostics::services() {
    local profile current config=null saved='{}' checks keys key digest findings summary
    local -a tokens=()
    profile=$(profiles::active services) || return 1
    if [[ $profile != unmanaged ]]; then
        config=$(profiles::get "$profile" services) || return 1
        saved=$(profile_controls::_read services) || return 1
    fi
    current=$(profile_controls::snapshot services) || return 1
    checks=$(profile_controls::_service_checks "$current" "$config" "$saved") || return 1
    # Bind a recheck to the assignment and intended policy, never to the
    # changing observation or a row number. No caller supplies a systemd name.
    keys=$(jq -r '.[] | [.unit,.policy,(if .policy=="baseline" then .expected else "" end)] | @tsv' <<<"$checks") || return 1
    while IFS= read -r key; do
        [[ -n $key ]] || continue
        digest=$(status::_digest "$profile $key") || return 1
        tokens+=("$digest")
    done <<<"$keys"
    findings=$(jq -ce --arg target "${DIAGNOSTICS_TARGET:-}" --arg profile "$profile" --args '
        def describe: if .==null then "not installed" else .enabled+", "+.active end;
        [to_entries[] | $ARGS.positional[.key] as $token | select($target=="" or $target==$token) | .value |
         (.verified and (.changed or .edited | not)) as $ok |
         {title:.unit,service_token:$token,state:(if $ok then "active" else "partial" end),
          detail:("Expected "+.expected+". Observed "+(.actual|describe)+"."
            + (if .changed then " Last recorded "+(.previous|describe)+"." else "" end)
            + (if .edited then " The saved profile choice changed." else "" end)),
          source:("systemd · "+.unit+(if $profile=="unmanaged" then " · no assigned profile" else " · "+$profile+" · services."+.group+" = "+.policy end)),
          action:(if $ok then "No change is required for this unit."
            elif .changed then "Review the external change with your administrator. Restore the last recorded state if appropriate, then recheck this unit. OctoShield will not overwrite it."
            elif .missing then "Review whether this service should be installed before enabling it."
            elif $profile=="unmanaged" then "Review whether this service is needed before assigning a services profile."
            else "Review "+$profile+" under Profiles & protection → Advanced options → Listening services, or use octoshield profile apply "+$profile+" services. Recheck this unit after applying." end)}]
        | sort_by(.state=="active")' "${tokens[@]}" <<<"$checks") || return 1
    if [[ $findings == '[]' && -n ${DIAGNOSTICS_TARGET:-} ]]; then
        summary='The selected unit, assignment or policy has changed or disappeared. Review all services before continuing.'
    elif [[ $findings == '[]' ]]; then
        summary='No known system sharing services are installed. Per-user services are outside this check.'
    elif [[ $profile == unmanaged ]]; then
        summary='No profile is assigned. Review services that are running or can be activated. Firewall access is separate.'
    else
        summary="Checking system services assigned to $profile. Starting a service does not open firewall access."
    fi
    diagnostics::_document services 'System sharing services' "$summary" "$findings"
}

diagnostics::dispatch() {
    diagnostics::validate "$@" || return 2
    core::require_root || return 1
    local DIAGNOSTICS_OFFSET=${3:-0} DIAGNOSTICS_TARGET=${4-}
    "diagnostics::$2"
}

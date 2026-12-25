#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Reviewed, grouped firewall permissions. Both frontends use this adapter and
# the existing profile engine; callers hold core::begin's mutation lock.

access::valid_id() { [[ ${1-} =~ ^[gr][0-9]{1,16}-[0-9]{1,10}-[0-9]{1,5}$ ]]; }
access::valid_ports() {
    local value=${1-} port
    local -a validated_ports=()
    [[ ${#value} -le 191 && $value =~ ^[0-9]+(,[0-9]+)*$ ]] || return 1
    IFS=, read -r -a validated_ports <<<"$value"
    ((${#validated_ports[@]} <= 32)) || return 1
    for port in "${validated_ports[@]}"; do profiles::valid_port "$port" || return 1; done
    [[ $(printf '%s\n' "${validated_ports[@]}" | sort -u | wc -l) -eq ${#validated_ports[@]} ]]
}
access::_valid_permission() {
    [[ $# -eq 6 ]] && access::valid_ports "$1" && [[ $2 == tcp || $2 == udp ]] &&
        profiles::valid_source "$3" && profiles::valid_interface "${4%%@*}" || return 1
    if [[ $4 == *@* ]]; then
        [[ ${4%%@*} != any && $3 != any ]] && office::valid_uuid "${4#*@}" || return 1
    fi
    if [[ $5 == keep ]]; then
        [[ $6 == update ]] || return 1
        return 0
    fi
    if [[ $5 == *+disconnect ]]; then
        [[ $4 == *@* && $5 =~ ^[1-9][0-9]{0,4}\+disconnect$ ]] || return 1
    else
        [[ $5 =~ ^(0|[1-9][0-9]{0,4})$ ]] || return 1
    fi
    ((10#${5%+disconnect} <= 10080))
}
access::validate() {
    case "${1-}" in
        list) [[ $# -eq 1 || $# -eq 2 ]] && { [[ $# -eq 1 ]] || profiles::valid_name "$2"; } ;;
        recover | reconcile) [[ $# -eq 2 ]] && profiles::valid_name "$2" ;;
        restore) [[ $# -eq 1 ]] ;;
        allow) [[ $# -eq 7 ]] && profiles::valid_name "$2" && access::_valid_permission "${@:3}" "$1" ;;
        update) [[ $# -eq 8 ]] && profiles::valid_name "$2" && access::valid_id "$3" && access::_valid_permission "${@:4}" "$1" ;;
        revoke) [[ $# -eq 3 ]] && profiles::valid_name "$2" && access::valid_id "$3" ;;
        *) return 1 ;;
    esac
}
access::mutates() { [[ ${1-} != list ]]; }

# Only active physical links, independent of saved-connection paging. No
# keyfiles, resolver or profile settings are needed by the LAN selector.
access::_networks() {
    local rows uuid interface link count=0 CONNECTIONS_DEADLINE=$((SECONDS + 5))
    rows=$(connections::_active 2>/dev/null) || return 0
    while IFS=: read -r uuid interface; do
        office::valid_uuid "$uuid" || continue
        connections::_physical "$interface" || continue
        ((count < 16 && SECONDS < CONNECTIONS_DEADLINE)) || break
        link=$(connections::_link "$uuid" "$uuid:$interface") || continue
        jq -c 'select(.active and .lan_candidate) | {uuid,name,interface,active,lan_candidate,subnets:.subnets[:16]}' <<<"$link" || return 1
        count=$((count + 1))
    done <<<"$rows"
}

# The UUID protects selection during review. UFW enforces only the stored
# subnet and interface, which can recur on another network after approval.
access::_selected_network() {
    local uuid=$1 interface=$2 source=$3 active row
    [[ -n $uuid ]] || return 0
    if active=$(connections::_active) && grep -Fxq "$uuid:$interface" <<<"$active" &&
        row=$(connections::_link "$uuid" "$uuid:$interface") &&
        jq -e --arg uuid "$uuid" --arg interface "$interface" --arg source "$source" '
          .active and .lan_candidate and .uuid==$uuid and .interface==$interface
          and (.subnets|index($source)!=null)' <<<"$row" >/dev/null &&
        active=$(connections::_active) && grep -Fxq "$uuid:$interface" <<<"$active"; then
        return 0
    fi
    core::die 'The selected connection, interface or subnet changed or could not be verified. Refresh and select the network again.'
    return 1
}

# Only a reviewed, finite LAN grant can have an activation. Compare against
# current NetworkManager evidence, never a possibly stale dispatcher event.
# When the manager is unavailable, narrow only these opted-in grants.
access::_ended() {
    local links
    links=$(connections::activations) || links=''
    jq -cs --arg links "$links" '
        ($links | split("\n") | map(split(" ")[2])) as $active |
        [.[] | (.rules[]?, .policy.rules[]?, .profiles[]?.firewall.rules[]?)
            | .activation // empty] | unique - $active'
}

access::check_activations() {
    local ended
    [[ $1 == *'"activation"'* ]] || return 0
    if ! ended=$(access::_ended <<<"$1") || [[ $ended != '[]' ]]; then
        core::die 'A temporary share belongs to an ended or unverifiable connection. Refresh permissions before applying.'
        return 1
    fi
}

access::default_profile() {
    local document=${1-}
    [[ -n $document ]] || document=$(profiles::state) || return 1
    jq -er 'if .active.firewall!="unmanaged" then .active.firewall
      elif .global!="unmanaged" then .global elif .profiles.home!=null then "home"
      else (.profiles|keys|first) end' <<<"$document"
}

# Read-only assessment shared by the form and its mutation guard. A historical
# failure remains visible even when native inspection now finds matching rules.
# Only an explicitly reviewed Apply/Restore completes that failed operation.
access::_assessment() {
    local profile=$1 active=$2 document=$3 saved='' current='' desired result message transaction='' directory
    local ready=false can_apply=false can_restore=false can_reconcile=false matches=false narrowed=false baseline_available=false
    local reason=unavailable summary='Firewall state or recovery evidence could not be read. Inspect the last change before retrying.' observed
    result=$(jq -r '.results.firewall.status//"unmanaged"' <<<"$document") || return 1
    message=$(jq -r '.results.firewall.message//"No previous firewall operation is recorded."' <<<"$document") || return 1
    transaction=$(jq -r '.results.firewall.transaction//""' <<<"$document") || return 1
    if ! profiles::valid_transaction "$transaction" ||
        ! profiles::_secure_file "$CORE_STATE/backups/$transaction" directory ||
        ! profiles::_secure_file "$CORE_STATE/backups/$transaction/actions.log"; then transaction=; fi
    observed=$(profile_controls::firewall_observe "$profile" 2>/dev/null) || observed='{}'
    observed=$(jq -ce 'select(type=="object" and (.state|IN("active","inactive","partial","unknown","unsupported")) and
        (.summary|type=="string" and length<=1024)) | {state,summary}' <<<"$observed" 2>/dev/null) ||
        observed='{"state":"unknown","summary":"Current native firewall policy could not be inspected."}'
    directory=$(profile_controls::_directory) || return 1
    if saved=$(profile_controls::_read firewall 2>/dev/null); then
        if profile_controls::firewall_baseline_available 2>/dev/null; then baseline_available=true; fi
        if current=$(profile_controls::snapshot firewall 2>/dev/null); then
            if profile_controls::_host_matches "$saved" "$current"; then matches=true; fi
            if [[ $matches == false ]] && profile_controls::_runtime_narrowed "$saved" "$current" >/dev/null 2>&1; then narrowed=true; fi
            desired=$(jq -c --arg p "$profile" '.profiles[$p].firewall' <<<"$document" | profile_controls::_hash) || return 1
            # Restoring the pre-adoption firewall is not the rollback path for
            # a permission change on an already verified managed profile. That
            # path reapplies the previous profile. Do not let a missing original
            # restore point invalidate independently matching current evidence.
            if [[ $baseline_available == false && $matches == true && $active == "$profile" &&
                $result == applied && $(jq -r .desired <<<"$saved") == "$desired" &&
                $(jq -r .state <<<"$observed") == active ]]; then
                reason=ready ready=true can_apply=true
                summary='The selected firewall profile is verified. Review a permission to allow, update or revoke access. The original firewall restore point could not be verified; Restore original firewall is unavailable. The retained recovery evidence has not been changed.'
            elif [[ $baseline_available == false ]]; then
                summary='The original firewall restore point could not be verified, and the selected current policy is not fully verified. Inspect the last change before recovery; no firewall or recovery records were changed.'
            elif [[ $matches == false && $narrowed == false ]]; then
                reason=drift
                summary='The native firewall differs from the recorded state. Review external changes here before applying a saved profile or restoring the original settings.'
                if profile_controls::firewall_reconcile_safe >/dev/null 2>&1; then can_reconcile=true; fi
                if [[ $can_reconcile == false ]]; then
                    summary='The native firewall differs from the recorded state and contains unsupported or unsafe configuration. Inspect its rules and the last change; automatic reconciliation is unavailable.'
                fi
            else
                can_apply=true can_restore=true
                if [[ $active != unmanaged && $active != "$profile" ]]; then
                    reason=different-profile
                    summary="Firewall currently uses $active. Select that profile for a permission change, or review and apply the selected $profile firewall profile here."
                elif [[ $result == failed || $result == applying || $active == unmanaged ]]; then
                    reason=incomplete
                    summary='The previous firewall change did not complete. Review and apply the selected firewall profile here, or restore the original firewall settings. This is a saved result, not a running operation.'
                elif [[ $narrowed == true ]]; then
                    reason=pending
                    summary='Temporary access ended early. A reload or reboot can remove temporary rules. Review and apply the saved profile only to reactivate unexpired permissions at their original deadlines.'
                elif [[ $result == pending || $(jq -r .desired <<<"$saved") != "$desired" ]]; then
                    reason=pending
                    summary='This firewall profile has saved changes awaiting Apply, or needs reapplication after reviewed recovery. Apply it before adding or editing permissions. You can revoke verified active permissions separately.'
                elif [[ $(jq -r .state <<<"$observed") != active ]]; then
                    reason=incomplete
                    summary='Current native rules do not verify against the selected firewall profile. Inspect the finding below, then review and apply the profile or restore its original settings.'
                else
                    reason=ready ready=true
                    summary='The selected firewall profile is verified. Review a permission to allow, update or revoke access.'
                fi
            fi
        else
            summary='The current native firewall snapshot could not be read. Inspect and refresh before changing permissions; the last applied result alone does not verify current policy.'
        fi
    elif [[ $active == unmanaged && $result != failed && $result != applying &&
        ! -e $directory/firewall.json && ! -L $directory/firewall.json &&
        ! -e $directory/firewall-baseline && ! -L $directory/firewall-baseline ]]; then
        reason=unmanaged ready=true can_apply=true
        summary='No profile controls the firewall. The next reviewed application will show and replace native UFW exceptions while retaining an original recovery baseline.'
    fi
    jq -cn --arg reason "$reason" --arg summary "$summary" --arg result "$result" --arg message "$message" --arg transaction "$transaction" \
        --argjson ready "$ready" --argjson apply "$can_apply" --argjson restore "$can_restore" --argjson reconcile "$can_reconcile" --argjson observed "$observed" \
        '{ready:$ready,summary:$summary,recovery:{reason:$reason,last_result:$result,message:$message,transaction:$transaction,
          can_apply:$apply,can_restore:$restore,can_reconcile:$reconcile,observed:$observed}}'
}

# A draft and the status observer affect admission, not the ownership of a
# previously verified rule. Check the recorded policy against both kernel
# families independently, without changing the profile or accepting drift.
access::_live_policy() {
    local profile=$1 document=$2 saved=$3 current=$4 policy
    jq -e --arg p "$profile" '.active.firewall==$p and (.results.firewall.status|IN("applied","pending","failed"))' <<<"$document" >/dev/null || return 1
    policy=$(jq -ce '.policy' <<<"$saved") || return 1
    [[ $(profile_controls::_hash <<<"$policy") == "$(jq -er .desired <<<"$saved")" ]] || return 1
    jq -c --arg p "$profile" --argjson policy "$policy" '.profiles[$p].firewall=$policy' <<<"$document" | profiles::_validate_document || return 1
    if ! profile_controls::_host_matches "$saved" "$current"; then
        profile_controls::_runtime_narrowed "$saved" "$current" || return 1
        policy=$(jq -c '.rules|=map(select(.expires_at==0))' <<<"$policy") || return 1
    fi
    profile_controls::_firewall_verified "$policy" || return 1
    printf '%s\n' "$policy"
}

access::list() {
    local profile=${1-} document active assessment now saved current networks live='{"rules":[]}'
    document=$(profiles::state) || return 1
    active=$(jq -r .active.firewall <<<"$document") || return 1
    [[ -n $profile ]] || profile=$(access::default_profile "$document") || return 1
    profiles::valid_name "$profile" || return 1
    jq -e --arg p "$profile" '.profiles[$p]!=null' <<<"$document" >/dev/null || {
        core::die 'The selected firewall profile no longer exists. Refresh permissions.'
        return 1
    }
    assessment=$(access::_assessment "$profile" "$active" "$document") || return 1
    if [[ $active == "$profile" ]] && ! jq -e '.ready' <<<"$assessment" >/dev/null &&
        saved=$(profile_controls::_read firewall 2>/dev/null) && current=$(profile_controls::snapshot firewall 2>/dev/null); then
        live=$(access::_live_policy "$profile" "$document" "$saved" "$current" 2>/dev/null) || live='{"rules":[]}'
    fi
    now=$(date +%s) || return 1
    networks=$(access::_networks | jq -cs '.') || networks='[]'
    jq -cn --argjson networks "$networks" --argjson doc "$document" --argjson assessment "$assessment" --argjson live "$live" --arg p "$profile" --arg active "$active" --argjson now "$now" '
      def permissions($state):
         group_by([(.group//.id),.protocol,.source,.interface,.expires_at]) |
         map(.[0] as $first | (map(.port)|sort|map(tostring)|join(",")) as $ports |
           {id:($first.group//$first.id),label:(if $ports=="80,443" and $first.protocol=="tcp" then "Web server (HTTP + HTTPS)"
              elif $ports=="22" and $first.protocol=="tcp" then "Incoming SSH" else (($first.protocol|ascii_upcase)+" "+$ports) end),
            ports:$ports,protocol:$first.protocol,source:$first.source,interface:$first.interface,expires_at:$first.expires_at,
            state:(if $first.expires_at>0 and $first.expires_at<=$now then "expired" else $state end)} + (if $first.activation then {stop_on_disconnect:true} else {} end));
      (if $assessment.recovery.reason=="ready" then "active" elif $assessment.recovery.reason=="incomplete" then "failed"
       elif $assessment.recovery.reason|IN("pending","unmanaged","different-profile") then "pending" else "unknown" end) as $state |
      ($live.rules | permissions("active")) as $verified |
      ($doc.profiles[$p].firewall.rules | permissions($state)) as $saved |
      {kind:"access",networks:$networks,profile:$p,assigned_profile:$active,managed:($active!="unmanaged"),state:$state,checked_at:$now,
       ready:$assessment.ready,summary:$assessment.summary,recovery:$assessment.recovery,
       rules:($verified + ($saved | map(. as $row | select(all($verified[];del(.state)!=($row|del(.state)))))))}'
}

access::_ready() {
    local profile=$1 active=$2 document=$3 assessment
    jq -e --arg p "$profile" '.profiles[$p]!=null' <<<"$document" >/dev/null || return 1
    assessment=$(access::_assessment "$profile" "$active" "$document") || return 1
    if ! jq -e '.ready==true' <<<"$assessment" >/dev/null; then
        core::die "$(jq -r .summary <<<"$assessment")"
        return 1
    fi
    [[ $active != unmanaged ]] || profile_controls::preflight firewall "$profile"
}

access::_covers_source() {
    local family=4 granted requested
    [[ $1 == any || $1 == "$2" ]] && return 0
    [[ $1 != *:* ]] || family=6
    granted=$(profiles::network "$1" "$family") || return 1
    requested=$(profiles::network "$2" "$family") || return 1
    # Compare the requested address under the existing grant's mask.
    ((${granted##*/} <= ${requested##*/})) &&
        [[ $granted == "$(profiles::network "${2%/*}/${granted##*/}" "$family")" ]]
}

access::_candidate() {
    local document=$1 profile=$2 identifier=$3 ports=$4 protocol=$5 source=$6 interface=$7 expires=$8 now=$9 remove_id=${10:-$3} activation=${11-} port id sources grant
    local -a values=()
    # Removing the selected group first makes an edit one saved transaction.
    document=$(jq -c --arg p "$profile" --arg id "$remove_id" '.profiles[$p].firewall.rules |= map(select((.group//.id)!=$id))' <<<"$document") || return 1
    IFS=, read -r -a values <<<"$ports"
    for port in "${values[@]}"; do
        sources=$(jq -r --arg p "$profile" --argjson port "$port" --arg protocol "$protocol" --arg interface "$interface" --argjson now "$now" '
          .profiles[$p].firewall.rules[] | select(.port==$port and .protocol==$protocol and (.interface=="any" or .interface==$interface) and (.expires_at==0 or .expires_at>$now)) | .source' <<<"$document") || return 1
        while IFS= read -r grant && [[ -n $grant ]]; do
            access::_covers_source "$grant" "$source" || continue
            core::die "Port $port already has this permission or wider access. Edit that permission instead of adding a narrower duplicate."
            return 1
        done <<<"$sources"
        while :; do
            id="r$now-$$-$RANDOM"
            jq -e --arg p "$profile" --arg id "$id" 'all(.profiles[$p].firewall.rules[];.id!=$id)' <<<"$document" >/dev/null && break
        done
        document=$(jq -c --arg p "$profile" --arg id "$id" --arg group "$identifier" --argjson port "$port" --arg protocol "$protocol" --arg source "$source" --arg interface "$interface" --argjson expires "$expires" --arg activation "$activation" '
          .profiles[$p].firewall.rules += [{id:$id,port:$port,protocol:$protocol,source:$source,interface:$interface,expires_at:$expires}
            + (if $activation!="" then {activation:$activation} else {} end)
            + (if ($group|startswith("g")) then {group:$group} else {} end)]' <<<"$document") || return 1
    done
    profiles::_validate_document <<<"$document" || {
        core::die 'This change would exceed the firewall permission limit.'
        return 1
    }
    printf '%s\n' "$document"
}

access::_rollback() {
    local before=$1 profile=$2 active=$3 identifier=$4 candidate=$5 policy saved selected current expected withdrawn=false
    # Restoring the original baseline can disable UFW and requires separate
    # consent. Remove our verified grant first, even if that review is declined.
    if saved=$(profile_controls::_read firewall 2>/dev/null) &&
        policy=$(jq -ce --arg p "$profile" '.profiles[$p].firewall' <<<"$candidate") &&
        selected=$(jq -ce --arg id "$identifier" '.rules|=map(select((.group//.id)==$id))|select(.rules|length>0)' <<<"$policy") &&
        profile_controls::_firewall_verified "$policy" && current=$(profile_controls::snapshot firewall) &&
        expected=$(profile_controls::_hash <<<"$current") &&
        jq -e --argjson policy "$policy" --arg expected "$expected" '.policy==$policy and .expected==$expected' <<<"$saved" >/dev/null &&
        access::_edit_rules "$profile" "$selected" "$policy" "$saved"; then
        withdrawn=true
        core::log 'The new permission was withdrawn.'
    fi
    profiles::_save "$before" || return 1
    if [[ $active != unmanaged ]]; then
        # Never replay a revoked grant. A failed replacement stays visible.
        [[ $withdrawn == true ]] && return 5
        return 1
    fi
    profile_controls::restore firewall || {
        [[ $? == 3 && $withdrawn == true ]] && return 3
        return 1
    }
    core::record "ACCESS rollback $profile"
}

# Edit one group only. Withdraw its old scope before adding a replacement.
# A failed readback must never trigger a replay of a previous grant or draft.
access::_edit_rules() {
    local profile=$1 selected=$2 policy=$3 saved=$4 added=${5-} current remaining action group persistent=false
    remaining=$(jq -c --argjson old "${selected:-null}" --argjson new "${added:-null}" \
        '.rules=(.rules-($old.rules//[])+($new.rules//[]))' <<<"$policy") || return 1
    for action in delete add; do
        if [[ $action == delete ]]; then group=$selected; else group=$added; fi
        [[ -n $group ]] || continue
        if jq -e '.rules[0].expires_at==0' <<<"$group" >/dev/null; then
            persistent=true
            profile_controls::_permanent_rules "$profile" "$group" "$action" || return 1
        else
            profile_firewall::temporary_apply "$group" "$action" || return 1
        fi
    done
    current=$(profile_controls::snapshot firewall) || return 5
    if [[ $persistent == false ]] && ! jq -es '.[0].observed.config==.[1].config' <<<"$saved $current" >/dev/null; then
        core::die 'UFW files changed during a temporary edit. Review the saved settings.'
        return 5
    fi
    if ! profile_controls::_firewall_verified "$remaining" 2>/dev/null; then
        # A permanent edit may cause a native reload. Never silently reopen
        # timers it removed, or accept the loss of the newly requested grant.
        [[ $persistent == true ]] || return 5
        remaining=$(jq -ce --argjson new "${added:-null}" '(.rules|length) as $n |
            .rules|=map(select(.expires_at==0 or (. as $r|($new.rules//[])|index($r)!=null))) |
            select((.rules|length)<$n)' <<<"$remaining") || return 5
        profile_controls::_firewall_verified "$remaining" || return 5
        core::log 'Temporary permissions ended early. Review and apply the saved profile to reactivate unexpired permissions at their original deadlines.'
    fi
    [[ $(profile_controls::snapshot firewall) == "$current" && $(profile_controls::_read firewall) == "$saved" ]] || return 5
    profile_controls::_record_firewall "$saved" "$current" "$remaining"
}

# Withdraw ended LAN grants together. Preserve pending edits and earlier
# failure records. Never apply a profile from a network notification.
access::_disconnect() {
    local before=$1 saved=$2 ended=$3 profile selected current policy draft
    profile=$(jq -er .active.firewall <<<"$before") || return 1
    draft=$(jq -c --argjson ended "$ended" '
        .profiles[].firewall.rules |= map(select(.activation as $a | $ended|index($a)==null))' <<<"$before") || return 1
    if jq -e --argjson ended "$ended" 'any(.policy.rules[]?; .activation as $a | $ended|index($a)!=null)' <<<"$saved" >/dev/null; then
        current=$(profile_controls::snapshot firewall) || return 1
        policy=$(access::_live_policy "$profile" "$before" "$saved" "$current") || return 1
        selected=$(jq -c --argjson ended "$ended" '
            .rules |= map(select(.activation as $a | $ended|index($a)!=null))' <<<"$policy") || return 1
        # A reload may have already removed every timed grant. Even with
        # an empty selection, commit that verified narrowing to the live record.
        access::_edit_rules "$profile" "$selected" "$policy" "$saved" || return 1
    fi
    profiles::_save "$draft" || return 1
    core::record 'ACCESS automatic disconnect cleanup verified'
}

access::cleanup_disconnected() (
    local before saved ended result
    # Avoid empty transactions on every dispatcher event and collector tick.
    [[ -f $CORE_STATE/profiles/state.json ]] || return 0
    before=$(profiles::state) || return 1
    saved=$(profile_controls::_read firewall 2>/dev/null) || saved='{}'
    [[ $before == *'"activation"'* || $saved == *'"activation"'* ]] || return 0
    ended=$(access::_ended <<<"$before $saved") || return 1
    [[ $ended != '[]' ]] || return 0
    if [[ $saved == '{}' && $(jq -r .active.firewall <<<"$before") != unmanaged ]]; then return 1; fi
    # A failed withdrawal may have left only a subset of a group. Avoid
    # generating endless transactions while ownership remains unconfirmed.
    if jq -e '.results.firewall.status=="failed"' <<<"$before" >/dev/null && [[ $saved == *'"activation"'* ]]; then
        local current
        current=$(profile_controls::snapshot firewall) || return 1
        access::_live_policy "$(jq -r .active.firewall <<<"$before")" "$before" "$saved" "$current" >/dev/null || return 1
    fi
    core::try_begin 'Stop sharing on disconnected networks' || return "$?"
    # A concurrent writer may already have resolved this. Retry on the next tick.
    [[ $(profiles::state) == "$before" && $(profile_controls::_read firewall 2>/dev/null || printf '{}') == "$saved" ]] || return 75
    if access::_disconnect "$before" "$saved" "$ended"; then
        core::record COMPLETE
    else
        result=$?
        profiles::_result firewall failed 'Closure unconfirmed. Check temporary permissions and retry Stop sharing.' || :
        core::record 'UNVERIFIED disconnect cleanup' || :
        return "$result"
    fi
)

access::revoke() {
    CORE_PARTIAL=false
    local profile=$1 identifier=$2 before saved current policy selected draft directory now result previous
    controls::local_console || return 1
    before=$(profiles::state) || return 1
    if ! saved=$(profile_controls::_read firewall) || ! current=$(profile_controls::snapshot firewall) ||
        ! policy=$(access::_live_policy "$profile" "$before" "$saved" "$current"); then
        core::die 'Closure unconfirmed. Inspect the assigned firewall and resolve any external changes before revoking access.'
        return 1
    fi
    now=$(date +%s) || return 1
    selected=$(jq -ce --arg id "$identifier" --argjson now "$now" '.rules|=map(select((.group//.id)==$id)) |
        select((.rules|length)>0 and (.rules[0].expires_at==0 or .rules[0].expires_at>$now))' <<<"$policy") || {
        core::die 'Closure unconfirmed. This permission is no longer active. Inspect the firewall before choosing another permission.'
        return 1
    }
    draft=$(jq -c --arg p "$profile" --argjson selected "$selected" '.profiles[$p].firewall.rules -= $selected.rules' <<<"$before") || return 1
    core::log "Revoke in the $profile firewall profile. Pending edits will not be applied. This removes only the listed permissions for new connections. Other grants and established sessions may continue."
    jq -r '.rules[]|"  Remove \(.protocol)/\(.port) from \(.source) on \(.interface), " +
        (if .expires_at==0 then "permanent" else "expires "+(.expires_at|todateiso8601) end)' <<<"$selected" || return 1
    core::confirm 'Remove only these firewall permissions now?' || return 1
    directory=$(profile_controls::_directory) || return 1
    core::backup "$directory/firewall.json" && core::backup "$CORE_STATE/profiles/state.json" || return 1
    if [[ $(profiles::state) != "$before" || $(profile_controls::_read firewall) != "$saved" || $(profile_controls::snapshot firewall) != "$current" ]]; then
        core::die 'Closure unconfirmed. The firewall or profile changed during review. No permission was removed. Inspect the firewall again.'
        return 1
    fi
    previous=$(jq -er .results.firewall.status <<<"$before") || return 1
    profiles::_result firewall applying 'Withdrawing the reviewed firewall permission and verifying remaining access.' || return 1
    CORE_PARTIAL=true
    if access::_edit_rules "$profile" "$selected" "$policy" "$saved" &&
        profiles::_save "$draft" && profiles::_result firewall "$previous" 'The selected permission was removed. Remaining live rules were verified.' "$profile"; then
        core::record "ACCESS revoke $profile $identifier" || return 1
        access::list "$profile"
    else
        result=$?
        profiles::_result firewall failed 'Closure unconfirmed. Inspect the live firewall and saved policy before retrying.' || :
        core::die 'Closure unconfirmed. Some rules may have changed. Inspect the live firewall and saved policy before retrying.'
        return "$result"
    fi
}

access::change() {
    CORE_PARTIAL=false
    local operation=$1 profile=$2 identifier='' ports='' protocol='' source='' interface='' minutes=0
    local activation='' previous='' links firewall policy saved added result
    local before active candidate snapshot current now expiry=0 observation uuid='' remove_id=''
    shift 2
    case "$operation" in
        allow) ports=$1 protocol=$2 source=$3 interface=$4 minutes=$5 ;;
        update) identifier=$1 ports=$2 protocol=$3 source=$4 interface=$5 minutes=$6 ;;
        *) return 1 ;;
    esac
    controls::local_console || return 1
    if [[ $interface == *@* ]]; then
        uuid=${interface#*@}
        interface=${interface%%@*}
        access::_selected_network "$uuid" "$interface" "$source" || return 1
    fi
    if [[ $minutes == *+disconnect ]]; then
        minutes=${minutes%+disconnect}
        if ! links=$(connections::activations) ||
            ! activation=$(awk -v u="$uuid" -v d="$interface" '$1==u && $2==d {print $3}' <<<"$links") ||
            [[ ! $activation =~ ^[a-f0-9]{64}$ ]]; then
            core::die 'Cannot verify this network activation. Refresh connections before sharing.'
            return 1
        fi
    fi
    before=$(profiles::state) || return 1
    active=$(jq -r .active.firewall <<<"$before") || return 1
    if [[ $active != unmanaged ]]; then
        saved=$(profile_controls::_read firewall) || return 1
        policy=$(jq -ce --arg p "$profile" '.profiles[$p].firewall' <<<"$before") || return 1
    fi
    access::_ready "$profile" "$active" "$before" || return 1
    if [[ $operation == update ]]; then
        previous=$(jq -ce --arg p "$profile" --arg id "$identifier" '
          .profiles[$p].firewall | .rules|=map(select((.group//.id)==$id)) | select(.rules|length>0)' <<<"$before") || {
            core::die 'That permission changed or was removed. Refresh permissions and review it again.'
            return 1
        }
        remove_id=$identifier
        core::log "Replace this permission in the $profile firewall profile:"
        profiles::_review_rules "$previous" || return 1
        # Old standalone rules gain a group when edited to several ports.
        [[ $identifier != r* ]] || identifier=''
        if [[ $minutes == keep ]]; then
            expiry=$(jq -er '.rules[0].expires_at' <<<"$previous") || return 1
            activation=$(jq -r '.rules[0].activation//""' <<<"$previous") || return 1
            if [[ -n $activation ]] && ! jq -e --arg i "$interface" --arg s "$source" '
                .rules[0] | .interface==$i and .source==$s' <<<"$previous" >/dev/null; then
                core::die 'The original disconnect setting belongs to another scope. Select the network and a new duration.'
                return 1
            fi
        elif [[ -z $activation ]] && jq -e '.rules[0].activation' <<<"$previous" >/dev/null; then
            core::log 'This edit removes automatic cleanup on disconnect.'
        fi
    fi
    now=$(date +%s) || return 1
    if [[ -z $identifier ]]; then
        while :; do
            identifier="g$now-$$-$RANDOM"
            jq -e --arg p "$profile" --arg id "$identifier" 'all(.profiles[$p].firewall.rules[];(.group//.id)!=$id)' <<<"$before" >/dev/null && break
        done
    fi
    if [[ $minutes != keep ]] && ((minutes > 0)); then expiry=$((now + minutes * 60)); fi
    candidate=$(access::_candidate "$before" "$profile" "$identifier" "$ports" "$protocol" "$source" "$interface" "$expiry" "$now" "${remove_id:-$identifier}" "$activation") || return 1
    profile_controls::_expiry_ready "$(jq -c --arg p "$profile" '.profiles[$p].firewall' <<<"$candidate")" || return 1
    snapshot=$(profile_controls::snapshot firewall) || return 1
    if [[ $active == unmanaged ]]; then
        core::log "Adopt the firewall and replace its rules with the $profile policy and this permission."
    else
        profile_controls::_host_matches "$saved" "$snapshot" || return 1
        if [[ -n $previous ]] && jq -e --argjson previous "$previous" --arg p "$profile" --arg id "$identifier" '
            def scope: map(del(.id,.group)) | sort_by(.port);
            (.profiles[$p].firewall.rules|map(select(.group==$id))|scope)==($previous.rules|scope)' <<<"$candidate" >/dev/null; then
            core::log 'This permission is already in effect.'
            access::list "$profile"
            return
        fi
        core::log "Review $operation in firewall profile $profile. Only the selected permission will change."
    fi
    if [[ $minutes == keep ]]; then
        if ((expiry > 0)); then
            core::log "Keep the existing expiry at $(date -u --date="@$expiry" +%FT%TZ)."
        else
            core::log 'Keep this permission permanent.'
        fi
    elif ((minutes > 0)); then
        core::log "Allow for $minutes minutes from approval. Reload or reboot can end access early."
    else
        core::log 'Keep this permission in the profile until removed.'
    fi
    core::log "Selected permission: $protocol ports $ports from $source on $interface. This scopes host UFW input. Docker published ports need their own review."
    if [[ -n $activation ]]; then
        core::log 'Stop sharing when this network disconnects or its activation cannot be verified. Unexpected disconnects can delay cleanup. The time limit still applies.'
    elif [[ -n $uuid ]]; then
        core::log 'The selected network will be checked again. Disconnecting does not end this permission.'
    fi
    [[ $source != any ]] || core::log 'Any source allows incoming connections from every network that can reach this host.'
    core::log 'A subnet and interface do not authenticate a network. Another network can reuse the same subnet. Revoke the permission before changing networks.'
    core::confirm "Apply this reviewed firewall permission change now? Existing connections may continue." || return 1
    # A slow backup or NetworkManager check must not extend the grant.
    now=$(date +%s) || return 1
    core::backup "$CORE_STATE/profiles/state.json" || return 1
    core::backup "$(profile_controls::_directory)/firewall.json" || return 1
    current=$(profiles::state) || return 1
    if [[ $current != "$before" || $(profile_controls::snapshot firewall) != "$snapshot" ]] ||
        { [[ $active != unmanaged ]] && [[ $(profile_controls::_read firewall) != "$saved" ]]; }; then
        core::die 'The firewall or profile changed during review. Nothing was applied; refresh and review again.'
        return 1
    fi
    access::_selected_network "$uuid" "$interface" "$source" || return 1
    if [[ $minutes == keep ]]; then
        ((expiry == 0 || expiry > now)) || {
            core::die 'The permission expired during review. Choose a new duration to reactivate it.'
            return 1
        }
    elif ((minutes > 0)); then
        # Keep the reviewed rules and IDs. Only the new timer starts at approval.
        candidate=$(jq -c --arg p "$profile" --arg id "$identifier" --argjson expiry "$((now + minutes * 60))" '
            (.profiles[$p].firewall.rules[] | select(.group==$id) | .expires_at) = $expiry' <<<"$candidate") || return 1
    fi
    firewall=$(jq -ce --arg p "$profile" '.profiles[$p].firewall' <<<"$candidate") || return 1
    access::check_activations "$firewall" || return 1
    profiles::_save "$candidate" || return 1
    # Read by core::finish_change in the shared transaction handler.
    # shellcheck disable=SC2034
    CORE_PARTIAL=true
    if ! profiles::_result firewall applying 'Applying and verifying the reviewed permission change.'; then
        profiles::_save "$before" || core::die 'The saved permission could not be restored after a state-write failure. No native firewall change was started.'
        return 1
    fi
    result=0
    if [[ $active == unmanaged ]]; then
        profile_controls::apply firewall "$profile" && profiles::_result firewall applied 'Reviewed firewall permissions applied.' "$profile" &&
            observation=$(profile_controls::verify firewall) && jq -e '.state=="active"' <<<"$observation" >/dev/null || result=1
    else
        added=$(jq -ce --arg id "$identifier" '.rules|=map(select(.group==$id))|select(.rules|length>0)' <<<"$firewall") &&
            access::_edit_rules "$profile" "$previous" "$policy" "$saved" "$added" &&
            profiles::_result firewall applied 'The selected firewall permission was verified.' "$profile" || result=1
    fi
    if ((result == 0)) && access::_selected_network "$uuid" "$interface" "$source" && access::check_activations "$firewall"; then
        core::record "ACCESS $operation $profile $identifier" || return 1
        access::list "$profile"
        return
    fi
    access::_rollback "$before" "$profile" "$active" "$identifier" "$candidate" || {
        local rollback_result=$? message='Closure unconfirmed. Some rules may have changed. Inspect the firewall before retrying.'
        if [[ $rollback_result == 3 ]]; then
            message='The new permission was withdrawn. Use Restore original firewall to review and finish recovery.'
        elif [[ $rollback_result == 5 ]]; then
            message='The new permission was withdrawn. Previous grants were not reopened. Review the firewall before retrying.'
        fi
        profiles::_result firewall failed "$message" || :
        core::die "$message"
    }
    return 1
}

access::recover() {
    local profile=$1 document active assessment
    controls::local_console || return 1
    document=$(profiles::state) || return 1
    jq -e --arg p "$profile" '.profiles[$p]!=null' <<<"$document" >/dev/null || return 1
    active=$(jq -r .active.firewall <<<"$document") || return 1
    assessment=$(access::_assessment "$profile" "$active" "$document") || return 1
    jq -e '.recovery.can_apply==true' <<<"$assessment" >/dev/null || {
        core::die "$(jq -r .summary <<<"$assessment")"
        return 1
    }
    core::log "Review and apply the saved $profile firewall profile. Only its saved permissions are applied; other protection areas are unchanged."
    profiles::apply "$profile" firewall || return
    document=$(profiles::state) || return 1
    assessment=$(access::_assessment "$profile" "$profile" "$document") || return 1
    if ! jq -e '.ready==true' <<<"$assessment" >/dev/null; then
        profiles::_result firewall failed 'Firewall recovery did not pass the final native inspection. Review its current state before changing permissions.' || :
        core::die "$(jq -r .summary <<<"$assessment")"
        return 5
    fi
    core::record "ACCESS recover $profile" || return 1
    core::log "The saved $profile firewall profile is verified. Review your requested permission separately when ready."
}

access::restore() {
    local document active profile assessment
    controls::local_console || return 1
    document=$(profiles::state) || return 1
    active=$(jq -r .active.firewall <<<"$document") || return 1
    profile=$(access::default_profile) || return 1
    assessment=$(access::_assessment "$profile" "$active" "$document") || return 1
    jq -e '.recovery.can_restore==true' <<<"$assessment" >/dev/null || {
        core::die "No reviewed firewall restoration is available. $(jq -r .summary <<<"$assessment")"
        return 1
    }
    profiles::restore firewall || return
    core::record 'ACCESS restore original firewall' || return 1
    core::log 'The original firewall configuration was restored and verified. Other protection areas and saved profile permissions were retained.'
}

access::_review_file() {
    local file=$1
    core::safe_file "$file" 32768 || return 1
    if [[ -s $file ]]; then LC_ALL=C grep -Iq . "$file" || return 1; fi
    printf '\nCurrent configuration file: %s\n' "$file"
    cat -- "$file" || return 1
    printf '\n'
}

# Old records contain file fingerprints, not previous file bodies. Show the
# real kernel difference and current configuration without inventing a diff.
access::_reconcile_preview() {
    local saved=$1 current=$2 previous field difference result file count=0 metadata
    previous=$(jq -ce '.observed//.before' <<<"$saved") || return 1
    jq -e --argjson current "$current" 'all([.,$current][]; type=="object" and
        (.config|type=="string" and test("^[a-f0-9]{64}$")) and
        (.status|type=="string" and length<=262144) and
        (.ipv4|type=="string" and length<=4194304) and (.ipv6|type=="string" and length<=4194304))' <<<"$previous" >/dev/null || return 1
    for field in status ipv4 ipv6; do
        result=0
        difference=$(diff -u --label "Recorded $field" --label "Current $field" \
            <(jq -er --arg field "$field" '.[$field] | select(type=="string")' <<<"$previous") \
            <(jq -er --arg field "$field" '.[$field] | select(type=="string")' <<<"$current")) || result=$?
        ((result <= 1)) || return 1
        [[ -z $difference ]] || printf '%s\n' "$difference"
    done
    if [[ $(jq -r .config <<<"$previous") != "$(jq -r .config <<<"$current")" ]]; then
        printf '\nThe on-disk configuration differs from its recorded fingerprint. The previous file contents are not available in that record. Review the current configuration below.\n'
    fi
    printf '\nUFW before/after hooks match supported, package-verified templates. Current configuration file inventory (ownership, mode and SHA-256):\n'
    while IFS= read -r -d '' file; do
        count=$((count + 1))
        ((count <= 64)) || return 1
        [[ -f $file && ! -L $file ]] || return 1
        metadata=$(stat -c '%u:%g:%a:%h:%s' -- "$file") || return 1
        printf '%s %s\n' "$metadata" "$file"
        sha256sum -- "$file" || return 1
    done < <(find "$PROFILE_ETC/ufw" -type f -print0 | sort -z)
    for file in "$PROFILE_ETC/default/ufw" "$PROFILE_ETC/ufw/ufw.conf" "$PROFILE_ETC/ufw/sysctl.conf" \
        "$PROFILE_ETC/ufw/user.rules" "$PROFILE_ETC/ufw/user6.rules"; do
        [[ -e $file || -L $file ]] || continue
        access::_review_file "$file" || return 1
    done
}

access::reconcile() {
    local profile=$1 saved current document reviewed preview updated directory expected
    controls::local_console || return 1
    document=$(profiles::state) || return 1
    jq -e --arg p "$profile" '.profiles[$p]!=null' <<<"$document" >/dev/null || return 1
    saved=$(profile_controls::_read firewall) || {
        core::die 'No safe saved firewall record is available for reconciliation. Inspect the recovery history.'
        return 1
    }
    if ! profile_controls::firewall_baseline_available || ! profile_controls::firewall_reconcile_safe; then
        core::die 'The firewall contains unsupported hooks or unsafe recovery evidence. No native policy or tracking state was changed.'
        return 1
    fi
    current=$(profile_controls::snapshot firewall) || return 1
    expected=$(profile_controls::_hash <<<"$current") || return 1
    if [[ $expected == "$(jq -r .expected <<<"$saved")" ]]; then
        core::log 'Current firewall settings already match the recorded state. Review and apply the selected saved profile, or restore the original firewall settings.'
        return 0
    fi
    preview=$(access::_reconcile_preview "$saved" "$current") || {
        core::die 'The current firewall configuration cannot be fully previewed safely. Inspect it manually before recovery; nothing was changed.'
        return 1
    }
    ((${#preview} <= 65536)) || {
        core::die 'The firewall differences exceed the review limit. Inspect them manually; no tracking state or native rules were changed.'
        return 1
    }
    core::log "Review the current firewall before recovering the selected $profile profile. Non-printing characters in the evidence below are escaped."
    printf '%s\n' "$preview" | LC_ALL=C sed -n l || return 1
    core::log 'Accepting records this current state for conflict checks. It does not change firewall rules, apply a profile, or replace the original recovery baseline. A later Apply replaces UFW exceptions with the selected saved profile; Restore reinstates the original configuration.'
    core::confirm 'Accept this displayed current firewall state as reviewed, keeping recovery pending?' || return 1
    reviewed=$(profile_controls::snapshot firewall) || return 1
    if [[ $reviewed != "$current" || $(profile_controls::_read firewall) != "$saved" || $(profiles::state) != "$document" ]]; then
        core::die 'The firewall or saved profile changed during review. No reconciliation was applied; inspect and review again.'
        return 1
    fi
    profile_controls::firewall_baseline_available && profile_controls::firewall_reconcile_safe || return 1
    directory=$(profile_controls::_directory) || return 1
    core::backup "$directory/firewall.json" || return 1
    core::backup "$CORE_STATE/profiles/state.json" || return 1
    if [[ $(profile_controls::snapshot firewall) != "$current" || $(profile_controls::_read firewall) != "$saved" || $(profiles::state) != "$document" ]]; then
        core::die 'The firewall changed while preparing its recovery record. Nothing was accepted; review again.'
        return 1
    fi
    updated=$(jq -c --arg expected "$expected" --argjson observed "$current" '.expected=$expected|.observed=$observed' <<<"$saved") || return 1
    profile_controls::_write firewall "$updated" || return 1
    if ! profiles::_result firewall pending 'Current firewall settings were accepted after review. Apply a selected saved firewall profile or restore the original settings before changing permissions.'; then
        profile_controls::_write firewall "$saved" || core::die 'Could not restore the previous tracking record after a state-write failure. Inspect the saved transaction.'
        return 1
    fi
    core::record "ACCESS reconcile $profile reviewed native firewall" || return 1
    core::log 'Current firewall state accepted. Native rules and the original baseline are unchanged; review Apply or Restore to finish recovery.'
}

access::dispatch() {
    access::validate "$@" || {
        core::die 'Invalid access command or arguments.'
        return 2
    }
    core::require_root || return 1
    case "$1" in
        list) access::list "${2-}" ;;
        allow | update) access::change "$@" ;;
        revoke) access::revoke "$2" "$3" ;;
        recover) access::recover "$2" ;;
        restore) access::restore ;;
        reconcile) access::reconcile "$2" ;;
    esac
}

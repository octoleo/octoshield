#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Private GUI adapter. All actions use the same modules as the terminal frontend.

api::validate() {
    case "${1-}" in
        access | connections | diagnostics) "${1}::validate" "${@:2}" && return 0 ;;
        apply)
            [[ $# -eq 2 ]] || return 1
            case "$2" in firewall | network | services | updates | apparmor | usb | monitor) return 0 ;; esac
            ;;
        usb)
            case "${2-}" in
                list | devices | saved) [[ $# -eq 2 ]] && return 0 ;;
                forget-saved) [[ $# -eq 4 && $3 =~ ^[a-f0-9]{64}$ ]] && profiles::valid_name "$4" && return 0 ;;
                enroll) [[ $# -eq 3 ]] && profiles::valid_name "$3" && return 0 ;;
                approve | revoke)
                    [[ $# -eq 6 && $4 =~ ^[a-f0-9]{64}$ ]] || return 1
                    usb::_validate_id "$3" >/dev/null 2>&1 && profiles::valid_name "$5" || return 1
                    case "$2:$6" in approve:once | approve:profile | revoke:block | revoke:forget) return 0 ;; esac
                    ;;
                allow)
                    [[ $# -eq 3 || ($# -eq 4 && $4 == --permanent) ]] || return 1
                    usb::_validate_id "$3" >/dev/null 2>&1 && return 0
                    ;;
                block | forget) [[ $# -eq 3 ]] && usb::_validate_id "$3" >/dev/null 2>&1 && return 0 ;;
            esac
            ;;
        profile) profiles::validate "${@:2}" && return 0 ;;
        office)
            case "${2-}" in
                firewall) [[ $# -eq 4 ]] && profiles::valid_port "$3" && office::valid_subnet "$4" && return 0 ;;
                network) [[ $# -eq 3 ]] && office::valid_uuid "$3" && return 0 ;;
                service) [[ $# -eq 3 ]] && office::valid_service "$3" && return 0 ;;
            esac
            ;;
        backups | status | inspect | repair) [[ $# -eq 1 ]] && return 0 ;;
        backup-show) [[ $# -eq 2 ]] && profiles::valid_transaction "$2" && return 0 ;;
        monitor)
            [[ $# -eq 2 ]] || return 1
            case "$2" in status | logs | disable) return 0 ;; esac
            ;;
    esac
    return 1
}

api::mutates() {
    case "$1 ${2-}" in
        'access '*) access::mutates "${@:2}" ;;
        'connections '*) connections::mutates "${@:2}" ;;
        'diagnostics '*) return 1 ;;
        'profile '*) profiles::mutates "${@:2}" ;;
        'repair ' | 'apply '* | 'office '* | 'usb allow' | 'usb block' | 'usb forget' | 'usb forget-saved' | 'usb enroll' | 'usb approve' | 'usb revoke' | 'monitor disable') return 0 ;;
        *) return 1 ;;
    esac
}

# FD3 is the sole protocol output. Every JSON record is serialized under a lock
# opened afresh, including records produced by synchronous pipeline children.
api::event() {
    local type=$1 text=${2-} prompt=${3:-0} code=${4-}
    case "$type:$code" in
        log:failed_*) profiles::valid_control "${code#failed_}" || return 1 ;;
        log: | done: | confirm: | log:error | log:profile_saved | log:usb_setup | confirm:usb_include | confirm:usb_identify) ;;
        *) return 1 ;;
    esac
    {
        flock -x 8 || return 1
        jq -cn --arg type "$type" --arg text "$text" --arg code "$code" --argjson prompt "$prompt" --arg started "${API_CHANGE_STARTED:-}" '
            if $type == "done" then {type:$type,success:($text == "true")}
                + (if $started == "true" or $started == "false" then {change_started:($started == "true")} else {} end)
            else {type:$type,text:($text | gsub("[\u0000-\u0008\u000b-\u001f\u007f]"; "") | .[0:4096])}
                | if $type == "confirm" then . + {id:$prompt} else . end
                | if $code != "" then . + {code:$code} else . end
            end' >&3
    } 8>"$API_DIRECTORY/events.lock"
}

# Native command output is captured in a private file. Flush it synchronously
# before every prompt, so the GUI sees the exact USB review before its question.
# FD7 retains its read offset as commands append; no concurrent output pump is
# needed and raw device strings can never become protocol records.
api::flush() {
    local line
    while IFS= read -r -n 4096 line <&7 || [[ -n $line ]]; do
        api::event log "$line" || return 1
    done
}

# Inventories must arrive as one complete JSON document. Log truncation must
# never hide permissions or corrupt strings. Only fixed read operations enter
# this route, and the serialized envelope respects the native protocol limit.
api::data() {
    local document event bytes
    bytes=$(stat -c %s -- "$API_DIRECTORY/output") || return 1
    ((bytes <= 65536)) || {
        api::event log 'This inspection exceeds the display limit. Narrow its scope and try again.'
        return 1
    }
    document=$(jq -cse --arg kind "$1" 'select(length == 1) | .[0] | select(type == "object" and .kind == $kind)' "$API_DIRECTORY/output") || {
        api::event log 'The inspection did not return a complete structured result.'
        return 1
    }
    event=$(jq -cn --arg text "$document" '{type:"data",text:$text}') || return 1
    bytes=$(printf '%s' "$event" | wc -c) || return 1
    # Leave room for the broker's request identifier in its outer envelope.
    ((bytes <= 65400)) || {
        api::event log 'This inspection exceeds the display limit. Narrow its scope and try again.'
        return 1
    }
    {
        flock -x 8 || return 1
        printf '%s\n' "$event" >&3
    } 8>"$API_DIRECTORY/events.lock"
}

api::confirm() {
    local answer
    api::flush || return 1
    ((API_CONFIRM_ID < 2147483647)) || return 1
    API_CONFIRM_ID=$((API_CONFIRM_ID + 1))
    api::event confirm "$*" "$API_CONFIRM_ID" "${CORE_PROMPT:-}" || return 1
    # The dedicated descriptor cannot be consumed by apt, ufw, or other commands.
    # Limit reads so malformed input cannot allocate an unbounded shell string.
    IFS= read -r -n 32 answer <&4 || return 1
    # Read by core::finish_change in the shared transaction handler.
    # shellcheck disable=SC2034
    if [[ $answer == "$API_CONFIRM_ID no" ]]; then
        CORE_DECLINED=true
        return 3
    fi
    [[ $answer == "$API_CONFIRM_ID yes" ]]
}

api::action_log() {
    profiles::valid_transaction "$1" && repair::safe_relative_file "$CORE_STATE" "backups/$1/actions.log"
}

api::backup_show() {
    api::action_log "$1" || {
        core::die 'The action record could not be verified as a private administrator file.'
        return 1
    }
    # Configuration snapshots may contain secrets. Only action history is shown.
    head -c 262144 -- "$CORE_STATE/backups/$1/actions.log" || return 1
}

# Only authenticated callers get this summary. Never index configuration
# contents, the body of the log, or commands outside our own BEGIN record.
api::activity() {
    local listing='' id line rows='' incomplete=false count=0
    if [[ -e $CORE_STATE || -L $CORE_STATE ]]; then
        core::safe_directory "$CORE_STATE" || return 1
        if [[ -e $CORE_STATE/backups || -L $CORE_STATE/backups ]]; then
            core::safe_directory "$CORE_STATE/backups" || return 1
            listing=$(find "$CORE_STATE/backups" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort -r | sed -n '1,51p') || return 1
        fi
    fi
    while IFS= read -r id; do
        [[ -n $id ]] || continue
        count=$((count + 1))
        if ((count > 50)) || ! api::action_log "$id"; then
            incomplete=true
            continue
        fi
        line=$(LC_ALL=C awk -v id="$id" '
            NR==1 && $2=="BEGIN" {
                for (i=($3=="GUI"?4:3); i<=NF && i<=7; i++) {
                    if ($i !~ /^[A-Za-z0-9_-]+$/ || length($i)>40) break
                    action=action (action?" ":"") $i
                }
            }
            {result=$2}
            END {
                outcome["COMPLETE"]="Completed"; outcome["DECLINED"]="Declined"; outcome["PARTIAL"]="Partial"
                outcome["FAILED"]="Failed"; outcome["INTERRUPTED"]="Interrupted"; outcome["UNVERIFIED"]="Unverified"
                print id "\t" (action?action:"Recorded operation") "\t" (result in outcome?outcome[result]:"No final result")
            }' "$CORE_STATE/backups/$id/actions.log") || return 1
        rows+="$line"$'\n'
    done <<<"$listing"
    jq -Rsc --argjson incomplete "$incomplete" '
        {kind:"activity",incomplete:$incomplete,records:[split("\n")[]|select(length>0)|split("\t")|
        {id:.[0],action:.[1],outcome:.[2]}]}' <<<"$rows"
}

api::inspect() (
    local result=0
    if declare -F status::refresh >/dev/null; then
        core::package_available || return 1
        # A manual refresh has the same deadline as background inspection.
        # timeout supervises only this read-only child and its descendants; it
        # never signals an administrator's protection change or guessed PID.
        core::timeout --kill-after=3s 60s /bin/bash -p "$OCTOSHIELD_ROOT/src/status-daemon" --inspect || result=$?
        case "$result" in
            0) ;;
            75)
                core::die 'A protection change is running or waiting. Status will refresh when it finishes. No changes were started by this inspection.'
                return 1
                ;;
            124 | 137)
                core::die 'The system inspection exceeded its time limit and was stopped automatically. No protection changes were started.'
                return 1
                ;;
            *)
                core::die 'The system inspection could not complete. No protection changes were started.'
                return 1
                ;;
        esac
    fi
    cli::status
)

# Private inventories share the observer's bounded process supervision. They
# hold a read lock only inside this disposable worker, never while the user is
# reviewing a screen. A blocked probe cannot retain a lock indefinitely.
api::details() {
    local result=0
    core::timeout --kill-after=3s 45s /bin/bash -p "$OCTOSHIELD_ROOT/src/status-daemon" --details "$@" || result=$?
    case "$result" in
        0) return 0 ;;
        75) core::die 'A protection change is in progress. Refresh these details when it finishes.' ;;
        124 | 137) core::die 'This inspection exceeded its time limit and was stopped. Existing protections were not changed.' ;;
        *) core::die 'These details could not be inspected. Review the preceding message and retry.' ;;
    esac
    return "$result"
}

api::dispatch() {
    case "$1" in
        access | connections)
            if [[ $2 == list ]]; then api::details "$@"; else "${1}::dispatch" "${@:2}"; fi
            ;;
        diagnostics) api::details "$@" ;;
        apply)
            case "$2" in
                firewall | network | services) controls::apply_conference "$2" ;;
                updates | apparmor) "controls::apply_$2" ;;
                monitor | usb) "${2}::apply" ;;
                *) return 2 ;;
            esac
            ;;
        profile) profiles::dispatch "${@:2}" ;;
        usb)
            case "$2" in
                list) usb::list ;;
                devices) usb::devices_json ;;
                saved) usb::saved ;;
                forget-saved) usb::forget_saved "$3" "$4" ;;
                enroll) usb::profile_enroll "$3" ;;
                approve | revoke | allow | block | forget) "usb::$2" "${@:3}" ;;
                *) return 2 ;;
            esac
            ;;
        office)
            case "$2" in
                firewall | network | service) "office::$2" "${@:3}" ;;
                *) return 2 ;;
            esac
            ;;
        backups) core::backups ;;
        backup-show) api::backup_show "$2" ;;
        status | inspect) api::inspect ;;
        repair) repair::run ;;
        monitor)
            case "$2" in
                status | logs | disable) "monitor::$2" ;;
                *) return 2 ;;
            esac
            ;;
        *) return 2 ;;
    esac
}

api::operation() {
    core::require_root || return 1
    core::supported_os || return 1
    if [[ $1 == backups ]]; then
        api::activity
    elif api::mutates "$@"; then
        api::change gui "$@"
    else
        api::dispatch "$@"
    fi
}

# Called only after validation in the privileged helper or the root CLI.
api::change() {
    local frontend=$1 result=0 label PROFILE_SAVE_SCOPE=full
    shift
    label=$*
    if [[ $frontend == gui ]]; then label="GUI $label"; fi
    core::timeout_program >/dev/null || return 1
    core::begin "$label" || return 1
    if [[ $frontend == gui ]]; then API_CHANGE_STARTED=true; fi
    api::dispatch "$@" || result=$?
    # A later decline can leave approved work in effect. Only skip a clean cancellation.
    if [[ ${CORE_DECLINED:-false} != true || ${CORE_PARTIAL:-unknown} == true ]] && declare -F status::refresh >/dev/null; then
        local scope=full
        case "$1:${2-}" in
            usb:* | apply:usb) scope=usb ;;
            access:* | office:firewall | apply:firewall) scope=firewall ;;
            connections:* | office:network | apply:network) scope=network ;;
            office:service | apply:services) scope=services ;;
            monitor:* | apply:monitor) scope=monitor ;;
            profile:apply) scope=${4:-full} ;;
            profile:restore) scope=${3:-full} ;;
            profile:save) scope=$PROFILE_SAVE_SCOPE ;;
            profile:create | profile:delete) scope=profiles ;;
        esac
        if [[ $1 == profile && ($scope == usb || ($scope == full && ($2 == apply || $2 == restore))) ]]; then
            core::refresh_status usb >/dev/null 2>&1 || core::log 'USB inspection unavailable.'
            [[ $scope != usb ]] || scope=profiles
        fi
        core::refresh_status "$scope" >/dev/null 2>&1 || core::log 'Status refresh failed. The background observer will retry.'
    fi
    core::finish_change "$result"
}

api::interrupted() {
    # Best effort only: native package/service commands may already have changed
    # state. A disconnected GUI must not make signal handling block on a pipe.
    if [[ -n ${CORE_TRANSACTION:-} ]]; then
        core::record "INTERRUPTED signal=$1; inspect partial changes before retrying" || :
    fi
    exit "$2"
}

# Shared transport for the two fixed, trusted adapters. Run in a subshell so
# protocol overrides never leak into the terminal CLI or caller's environment.
# Callbacks below are invoked indirectly by the shared control modules.
# shellcheck disable=SC2317,SC2329
api::serve() (
    local callback=${1-} result=0 base=/run structured='' API_DIRECTORY API_CONFIRM_ID=0 API_CHANGE_STARTED=''
    local CORE_PROMPT='' CORE_RESULT=''
    case "$callback" in api::operation | user_api::dispatch) ;; *) return 2 ;; esac
    shift
    case "$callback:${1-}:${2-}" in
        api::operation:backups:) structured=activity ;;
        api::operation:usb:saved) structured=usb ;;
        api::operation:access:list) structured=access ;;
        api::operation:connections:list) structured=connections ;;
        api::operation:diagnostics:show) structured=diagnostics ;;
        user_api::dispatch:containers:plan) structured=container-plan ;;
    esac
    if [[ $callback == api::operation ]] && api::mutates "$@"; then API_CHANGE_STARTED=false; fi
    exec 3>&1 4<&0
    if ((EUID != 0)); then base=${XDG_RUNTIME_DIR:-/tmp}; fi
    [[ $base == /* && -d $base ]] || return 1
    API_DIRECTORY=$(mktemp -d "$base/octoshield-gui.XXXXXXXX") || return 1
    trap 'rm -rf -- "$API_DIRECTORY"' EXIT
    chmod 0700 "$API_DIRECTORY" || return 1
    trap 'api::interrupted INT 130' INT
    trap 'api::interrupted TERM 143' TERM
    trap 'api::interrupted HUP 129' HUP
    : >"$API_DIRECTORY/output" || return 1
    exec 7<"$API_DIRECTORY/output" || return 1
    core::confirm() { api::confirm "$@"; }
    core::die() {
        api::flush && api::event log "$*" 0 error
        return 1
    }
    core::log() {
        api::flush || return 1
        api::event log "OctoShield: $*" 0 "$CORE_RESULT"
    }
    if [[ $callback == api::operation ]]; then
        # Preserve conffiles and keep package prompts off the GUI protocol.
        apt-get() {
            DEBIAN_FRONTEND=noninteractive command apt-get -o Dpkg::Options::=--force-confold "$@" </dev/null
        }
    fi
    "$callback" "$@" >>"$API_DIRECTORY/output" 2>&1 </dev/null || result=$?
    if [[ -n $structured && $result == 0 ]]; then
        api::data "$structured" || result=1
    else
        api::flush || result=1
    fi
    if ((result == 0)); then
        api::event 'done' true || return 1
    else api::event 'done' false || return 1; fi
    return "$result"
)

api::main() {
    # Validate before creating state, acquiring locks, or running any action.
    if ! api::validate "$@"; then
        printf '%s\n' '{"type":"log","text":"Invalid helper action or arguments."}' '{"type":"done","success":false}'
        return 2
    fi
    core::require_root || return 1
    api::serve api::operation "$@"
}

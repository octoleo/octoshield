#!/usr/bin/env bats
# SPDX-License-Identifier: Apache-2.0
# shellcheck disable=SC1091,SC2317,SC2329
load 'fixtures.sh'

setup() {
    source "$BATS_TEST_DIRNAME/../src/lib/profiles.sh"
    CORE_STATE="$BATS_TEST_TMPDIR/state"
    mkdir -m 0700 "$CORE_STATE"
    CALLS="$BATS_TEST_TMPDIR/calls"
    : >"$CALLS"
    FAIL=''
    CONFIRM=yes
    core::require_root() { :; }
    core::die() {
        printf '%s\n' "$*" >&2
        return 1
    }
    core::log() { :; }
    core::record() { :; }
    core::confirm() {
        printf 'confirm\n' >>"$CALLS"
        [[ $CONFIRM == yes ]]
    }
    controls::local_console() { :; }
    profile_controls::snapshot() { printf '{"fixture":"unchanged"}\n'; }
    # Ownership syscalls are the privilege boundary; filesystem/data validation
    # remains real, so the suite can run as an ordinary CI account.
    chown() { :; }
    fixture::unprivileged_install
    profiles::_secure_file() {
        [[ ! -L $1 ]] || return 1
        if [[ ${2-} == directory ]]; then [[ -d $1 && $(stat -c %a "$1") == 700 ]]; else [[ -f $1 && $(stat -c %a "$1") == 600 ]]; fi
    }
    profile_controls::preflight() {
        printf 'preflight %s\n' "$1" >>"$CALLS"
        [[ $FAIL != "preflight $1" ]]
    }
    profile_controls::apply() {
        printf 'apply %s\n' "$1" >>"$CALLS"
        [[ $FAIL != "unverified $1" ]] || return 5
        [[ $FAIL != "apply $1" ]]
    }
    profile_controls::verify() {
        printf 'verify %s\n' "$1" >>"$CALLS"
        if [[ $FAIL == "verify $1" ]]; then printf '{"state":"unknown"}\n'; else printf '{"state":"active"}\n'; fi
    }
    usb::profile_status() {
        printf 'verify usb\n' >>"$CALLS"
        jq -cn --arg p "$(profiles::active usb)" '{state:"active",profile:$p,verified:true}'
    }
    profile_controls::restore() {
        printf 'restore %s\n' "$1" >>"$CALLS"
        [[ $FAIL != "restore $1" ]]
    }
    usb::profile_preflight() { profile_controls::preflight usb; }
    usb::profile_apply() { profile_controls::apply usb; }
    usb::profile_restore() { profile_controls::restore usb; }
}

@test 'profile defaults are read-only and all presets use independent USB allowlists' {
    run profiles::dispatch list
    [ "$status" -eq 0 ]
    [ "$(jq length <<<"$output")" -eq 4 ]
    jq -e 'all(.[];(.usb|length)==0 and .services.ssh=="disabled")' <<<"$output"
    [ ! -e "$CORE_STATE/profiles" ]
}

@test 'private operation transaction is validated and excluded from public status' {
    local id=20261025T113206Z-1749361
    CORE_TRANSACTION=$id profiles::_result firewall failed 'Native application failed.'
    profiles::state | jq -e --arg id "$id" '.results.firewall.transaction==$id'
    profiles::public_status | jq -e '.results.firewall|has("transaction")|not'
    run profiles::_validate_document <<<"$(profiles::state | jq '.results.firewall.transaction="../escape"')"
    [ "$status" -ne 0 ]
    document=$(profiles::state | jq 'del(.results.firewall.transaction)')
    run profiles::_validate_document <<<"$document"
    [ "$status" -eq 0 ]
}
@test 'argument validation rejects option injection malformed addresses and broad unexpected keys' {
    for name in ../oops --profile 'a;id' 'AProfile' unmanaged; do
        run profiles::validate create "$name" home
        [ "$status" -ne 0 ]
    done
    for source in '1.2.3.999/24' '1.2.3.4/33' '::1/129' ':::1' 'a::b::c' '::;id'; do
        run profiles::validate rule-add home 443 tcp "$source" any 0
        [ "$status" -ne 0 ]
    done
    run profiles::validate set home sudo.enabled false
    [ "$status" -ne 0 ]
    run profiles::validate set home services.printing true
    [ "$status" -ne 0 ]
    run profiles::validate rule-add home 443 tcp '2001:db8::/32' eth0 60
    [ "$status" -eq 0 ]
}
@test 'create edit rule and delete use validated private JSON without executing data' {
    profiles::dispatch create workshop office
    profiles::dispatch set workshop services.printing enabled
    id=$(profiles::dispatch rule-add workshop 443 tcp 192.0.2.0/24 wlan0 60)
    result=$(profiles::dispatch show workshop)
    jq -e '.services.printing=="enabled" and .firewall.rules[0].port==443 and .firewall.rules[0].expires_at>0' <<<"$result"
    [ "$(stat -c %a "$CORE_STATE/profiles/state.json")" = 600 ]
    profiles::dispatch rule-remove workshop "$id"
    profiles::dispatch delete workshop
    run profiles::dispatch show workshop
    [ "$status" -ne 0 ]
}
@test 'all selected preflights finish before confirmation or first mutation' {
    profiles::dispatch apply conference
    [ "$(head -n5 "$CALLS")" = $'preflight firewall\npreflight usb\npreflight network\npreflight services\nconfirm' ]
    [ "$(profiles::active firewall)" = conference ]
    [ "$(profiles::state | jq -r .global)" = conference ]
}
@test 'failed preflight and declined confirmation make no profile or native changes' {
    FAIL='preflight network'
    run profiles::dispatch apply conference
    [ "$status" -ne 0 ]
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
    [ ! -e "$CORE_STATE/profiles/state.json" ]
    FAIL=''
    CONFIRM=no
    run profiles::dispatch apply conference
    [ "$status" -ne 0 ]
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}
@test 'partial switch reports failure and retains each actually applied assignment' {
    profiles::dispatch apply office
    FAIL='apply network'
    run profiles::dispatch apply conference
    [ "$status" -ne 0 ]
    result=$(profiles::state)
    jq -e '.global=="conference" and .active.firewall=="conference" and .active.usb=="conference" and .active.network=="office" and .active.services=="office" and .results.network.status=="failed"' <<<"$result"
    # Read the persisted results again, as a new observer would after restart.
    profiles::public_status | jq -e '.overrides=={} and .switch=={
        firewall:"verified",usb:"verified",network:"failed",services:"skipped"}'
    : >"$CALLS"
    FAIL='verify firewall'
    run profiles::dispatch apply conference
    [ "$status" -ne 0 ]
    [ "$(profiles::state)" = "$result" ]
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
    FAIL=''
    core::confirm() { FAIL='verify firewall'; }
    run profiles::dispatch apply conference
    [ "$status" -ne 0 ]
    [ "$(profiles::state)" = "$result" ]
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
    core::confirm() { :; }
    : >"$CALLS"
    profiles::dispatch apply conference
    grep -qx 'verify firewall' "$CALLS"
    grep -qx 'verify usb' "$CALLS"
    [ "$(grep '^apply ' "$CALLS")" = $'apply network\napply services' ]
    profiles::state | jq -e 'has("switch") == false and all(.active|del(.monitor)[];.=="conference") and .active.monitor=="unmanaged"'
}
@test 'unverified application leaves skipped results intact and deliberate later overrides survive retry' {
    profiles::_result services failed 'An earlier operation still needs recovery.'
    FAIL='unverified usb'
    run profiles::dispatch apply office
    [ "$status" -eq 5 ]
    profiles::state | jq -e '.switch.usb=="unverified" and .active.usb=="unmanaged"
       and .switch.services=="skipped" and .results.services.status=="failed"'
    FAIL=''
    profiles::dispatch apply home services
    profiles::public_status | jq -e '.overrides=={services:"home"} and .switch.services==null'
    : >"$CALLS"
    profiles::dispatch apply office
    [ "$(grep '^apply ' "$CALLS")" = $'apply usb\napply network' ]
    profiles::public_status | jq -e '.switch==null and .overrides=={services:"home"}'
}
@test 'rechecks the reviewed native state before each mutation in a global switch' {
    profile_controls::snapshot() {
        if [[ $1 == network ]] && grep -q '^apply usb' "$CALLS"; then
            printf '{"fixture":"external change"}\n'
        else printf '{"fixture":"unchanged"}\n'; fi
    }
    run profiles::dispatch apply home
    [ "$status" -ne 0 ]
    [ "$(grep '^apply ' "$CALLS")" = $'apply firewall\napply usb' ]
    profiles::public_status | jq -e '.switch.network=="failed" and .switch.services=="skipped"'
}
@test 'invalid switch outcomes are rejected and old profile documents remain readable' {
    profiles::_defaults | profiles::_validate_document
    run profiles::_validate_document <<<"$(profiles::_defaults | jq '.global="home"|.switch={network:"private data"}')"
    [ "$status" -ne 0 ]
}
@test 'a failed scoped restore cannot be overlooked when retrying later switch steps' {
    FAIL='apply services'
    run profiles::dispatch apply conference
    [ "$status" -ne 0 ]
    FAIL='restore network'
    run profiles::dispatch restore network
    [ "$status" -ne 0 ]
    FAIL=''
    : >"$CALLS"
    run profiles::dispatch apply conference
    [ "$status" -ne 0 ]
    profiles::state | jq -e '.results.network.status=="failed" and .switch.services=="failed"'
    source "$BATS_TEST_DIRNAME/../src/lib/status.sh"
    status::profile_snapshot | jq -e '.state=="switch_incomplete" and .switch.network=="unverified" and .switch.services=="failed"'
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}
@test 'individual override leaves global profile intact and appears in public metadata' {
    profiles::dispatch apply conference
    profiles::dispatch apply office firewall
    result=$(profiles::public_status)
    jq -e '.global=="conference" and .overrides.firewall=="office" and (.catalog|length)==4 and (has("profiles")|not)' <<<"$result"
    run profiles::dispatch delete office
    [ "$status" -ne 0 ]
}
@test 'failed first adoption can restore despite unmanaged assignment' {
    FAIL='apply firewall'
    run profiles::dispatch apply conference firewall
    [ "$status" -ne 0 ]
    [ "$(profiles::active firewall)" = unmanaged ]
    FAIL=''
    profiles::dispatch restore firewall
    grep -qx 'restore firewall' "$CALLS"
    [ "$(profiles::state | jq -r .results.firewall.status)" = unmanaged ]
}
@test 'declining the concrete baseline preview preserves the previous result and assignment' {
    profiles::dispatch apply office firewall
    profiles::_result firewall failed 'Earlier operation remains available.'
    before=$(profiles::state)
    profile_controls::restore() { return 3; }
    run profiles::dispatch restore firewall
    [ "$status" -eq 3 ]
    [ "$(profiles::state)" = "$before" ]
    [ "$(profiles::active firewall)" = office ]
}

@test 'invalid JSON or unsafe state permissions fails closed' {
    profiles::dispatch create custom home
    printf '{"schema":99}\n' >"$CORE_STATE/profiles/state.json"
    run profiles::dispatch list
    [ "$status" -ne 0 ]
    profiles::_defaults >"$CORE_STATE/profiles/state.json"
    chmod 0644 "$CORE_STATE/profiles/state.json"
    run profiles::dispatch list
    [ "$status" -ne 0 ]
}
@test 'state symlinks are rejected and target remains unchanged' {
    mkdir -m700 "$CORE_STATE/profiles"
    printf original >"$BATS_TEST_TMPDIR/target"
    ln -s "$BATS_TEST_TMPDIR/target" "$CORE_STATE/profiles/state.json"
    run profiles::dispatch create custom home
    [ "$status" -ne 0 ]
    [ "$(cat "$BATS_TEST_TMPDIR/target")" = original ]
}
@test 'expired records remain retryable when native expiry removal fails' {
    profiles::dispatch apply conference firewall
    document=$(profiles::state | jq '.profiles.conference.firewall.rules=[{id:"r1-1-1",port:443,protocol:"tcp",source:"any",interface:"any",expires_at:1}]')
    profiles::_save "$document"
    profile_controls::expiry_due() { return 0; }
    profile_controls::expire() { return 1; }
    run profiles::expire
    [ "$status" -ne 0 ]
    [ "$(profiles::get conference firewall.rules | jq length)" -eq 1 ]
    [ "$(profiles::state | jq -r .results.firewall.status)" = failed ]
}
@test 'successful expiry removes only expired entries and retains pending edits' {
    profiles::dispatch apply conference firewall
    document=$(profiles::state | jq '.profiles.conference.firewall.rules=[{id:"r1-1-1",port:443,protocol:"tcp",source:"any",interface:"any",expires_at:1},{id:"r1-1-2",port:88,protocol:"tcp",source:"any",interface:"any",expires_at:0}]')
    profiles::_save "$document"
    profile_controls::expiry_due() { return 0; }
    profile_controls::expire() { printf 'expire %s\n' "$1" >>"$CALLS"; }
    profiles::expire
    [ "$(profiles::get conference firewall.rules | jq '.[0].port')" -eq 88 ]
    grep -qx 'expire conference' "$CALLS"
}

# The editor transmits its inspected and edited values in the same fixed order.
office_editor() {
    BEFORE='true,false,baseline,baseline,disabled,disabled,disabled,disabled,true'
    AFTER='true,false,disabled,baseline,disabled,disabled,disabled,disabled,false'
}

@test 'preference-only copy does not carry incoming rules, connection exceptions or USB trust' {
    profiles::dispatch rule-add office 443 tcp 192.0.2.0/24 eth0 30 >/dev/null
    profiles::_save "$(profiles::state | jq -c '.profiles.office.network.connections={"11111111-2222-3333-4444-555555555555":{autoconnect:true}}')"
    usb::profile_edit_policy() {
        [[ $1 == travel ]] || return 1
        if [[ $2 == office ]]; then printf 'present\nallow id 1234:5678 hash "fixture" via-port "1-2"\n'; fi
    }
    usb::profile_edit_commit() { return 1; }
    profiles::dispatch create travel office preferences
    profiles::dispatch show travel | jq -e '.network=={autoconnect:true,discovery:false} and .services.printing=="baseline" and .firewall.rules==[] and .assigned==[]'
    [ ! -s "$CALLS" ]
    run profiles::validate create travel office unexpected
    [ "$status" -ne 0 ]
}

@test 'batch save edits two inactive preferences in one document, preserving independent changes' {
    office_editor
    profiles::dispatch create travel office preferences
    profiles::dispatch set travel network.discovery true
    profiles::dispatch save travel "$BEFORE" "$AFTER"
    profiles::dispatch show travel | jq -e '.network.discovery and .services.printing=="disabled" and .monitor.enabled==false'
    profiles::dispatch show office | jq -e '.services.printing=="baseline" and .monitor.enabled'
    [ ! -s "$CALLS" ]
    before=$(profiles::state)
    run profiles::dispatch save travel "$BEFORE" "$AFTER"
    [ "$status" -ne 0 ]
    [ "$(profiles::state)" == "$before" ]
    for invalid in "${AFTER}," "${AFTER/true/1}" "${AFTER/disabled/true}" "${AFTER/true/disabled}" "${AFTER},false" "${AFTER}"$'\n'; do
        run profiles::validate save travel "$BEFORE" "$invalid"
        [ "$status" -ne 0 ]
    done
}

@test 'one batch review applies changed assignments only and never replaces an override' {
    office_editor
    profiles::dispatch apply office
    profiles::dispatch apply office monitor
    profiles::dispatch apply home services
    : >"$CALLS"
    CONFIRM=no
    before=$(profiles::state)
    run profiles::dispatch save office "$BEFORE" "$AFTER"
    [ "$status" -eq 3 ]
    [ "$(profiles::state)" = "$before" ]
    : >"$CALLS"
    CONFIRM=yes
    profiles::dispatch save office "$BEFORE" "$AFTER"
    [ "$(cat "$CALLS")" = $'preflight monitor\nconfirm\napply monitor' ]
    profiles::dispatch show office | jq -e '.services.printing=="disabled" and .monitor.enabled==false and (.assigned|index("services")==null)'
    profiles::public_status | jq -e '.global=="office" and .overrides=={services:"home"}'
}

@test 'stale batch review cannot overwrite a change made before confirmation' {
    office_editor
    profiles::dispatch apply office monitor
    core::confirm() { profiles::dispatch set office network.discovery true; }
    : >"$CALLS"
    run profiles::dispatch save office "$BEFORE" "$AFTER"
    [ "$status" -ne 0 ]
    profiles::dispatch show office | jq -e '.monitor.enabled and .network.discovery'
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'editing the old active assignment does not turn a skipped switch step into an override' {
    office_editor
    profiles::dispatch apply office
    FAIL='apply network'
    run profiles::dispatch apply conference
    [ "$status" -ne 0 ]
    FAIL=
    profiles::dispatch save office "$BEFORE" "$AFTER"
    profiles::public_status | jq -e '.switch.services=="skipped" and .switch.monitor==null and .overrides=={}'
}

@test 'collector toggles review only the effective monitoring assignment and leave unrelated drafts intact' {
    source "$BATS_TEST_DIRNAME/../src/lib/monitor.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/cli.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/api.sh"
    profile_controls::_read() { printf '{}'; }
    profile_controls::snapshot() { printf '{"units":[{"enabled":"enabled","active":"active"}]}'; }
    profile_controls::conflict() { :; }
    core::require_local() { :; }
    core::timeout_program() { :; }
    core::begin() { :; }
    core::finish_change() { return "$1"; }
    core::supported_os() { :; }
    cli::installed_command() { printf '/bin/true\n'; }
    sudo() { api::validate "${@:3}" && api::dispatch "${@:3}"; }
    profiles::dispatch apply office
    profiles::dispatch apply home monitor
    profiles::dispatch set office services.printing disabled
    local before
    before=$(profiles::state)
    CONFIRM=no
    run api::dispatch monitor disable
    [ "$status" -ne 0 ]
    [ "$before" = "$(profiles::state)" ]
    CONFIRM=yes
    : >"$CALLS"
    cli::main monitor disable
    [ "$(cat "$CALLS")" = $'preflight monitor\nconfirm\napply monitor' ]
    profiles::state | jq -e --argjson before "$before" '
        .profiles.home.monitor.enabled==false and .results.monitor.status=="applied" and
        del(.profiles.home.monitor,.results.monitor)==($before|del(.profiles.home.monitor,.results.monitor))'
    : >"$CALLS"
    cli::main apply monitor
    [ "$(cat "$CALLS")" = $'preflight monitor\nconfirm\napply monitor' ]
    profiles::state | jq -e '.active.monitor=="home" and .profiles.home.monitor.enabled and .profiles.office.monitor.enabled'
}

@test 'scoped restore without a previous assignment or baseline cannot report success' {
    run profiles::dispatch restore network
    [ "$status" -ne 0 ]
    [[ $output == *'No original network baseline'* ]]
    run grep -q '^restore' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'a normal profile switch never changes or depends on optional event collection' {
    profiles::dispatch apply home monitor
    : >"$CALLS"
    FAIL='preflight monitor'
    profiles::dispatch apply public
    profiles::state | jq -e '.global=="public" and .active.monitor=="home" and .active.services=="public"'
    run grep monitor "$CALLS"
    [ "$status" -eq 1 ]
}

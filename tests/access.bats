#!/usr/bin/env bats
# SPDX-License-Identifier: Apache-2.0
# shellcheck disable=SC1091,SC2317,SC2329

load 'fixtures.sh'

setup() {
    bats_require_minimum_version 1.5.0
    source "$BATS_TEST_DIRNAME/../src/lib/core.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/profiles.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/profile_controls.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/access.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/office.sh"
    CORE_STATE="$BATS_TEST_TMPDIR/state"
    mkdir -m 0700 "$CORE_STATE"
    CALLS="$BATS_TEST_TMPDIR/calls"
    LIVE="$BATS_TEST_TMPDIR/live"
    SAVED="$CORE_STATE/profiles/controls/firewall.json"
    install -d -m 0700 "${SAVED%/*}"
    CLOCK="$BATS_TEST_TMPDIR/clock"
    : >"$CALLS"
    printf '1000\n' >"$CLOCK"
    printf '{"rules":[]}\n' >"$LIVE"
    CONFIRM=yes
    FAIL_APPLY=no
    FAIL_RESTORE=no
    CHANGE_DURING_REVIEW=no
    core::require_root() { :; }
    core::die() {
        printf '%s\n' "$*" >&2
        return 1
    }
    core::log() { printf '%s\n' "$*" >&2; }
    core::record() { printf 'record %s\n' "$*" >>"$CALLS"; }
    core::backup() { printf 'backup %s\n' "$*" >>"$CALLS"; }
    controls::local_console() { :; }
    core::confirm() {
        printf 'confirm\n' >>"$CALLS"
        printf '2000\n' >"$CLOCK"
        if [[ $CHANGE_DURING_REVIEW == yes ]]; then printf '{"external":true}\n' >"$LIVE"; fi
        [[ $CONFIRM == yes ]]
    }
    date() { if [[ $* == +%s ]]; then cat "$CLOCK"; else command date "$@"; fi; }
    chown() { :; }
    fixture::unprivileged_install
    profiles::_secure_file() {
        [[ ! -L $1 ]] || return 1
        if [[ ${2-} == directory ]]; then [[ -d $1 && $(stat -c %a "$1") == 700 ]]; else [[ -f $1 && $(stat -c %a "$1") == 600 ]]; fi
    }
    profile_controls::_hash() { sha256sum | cut -d ' ' -f1; }
    profile_controls::_directory() { printf '%s/profiles/controls\n' "$CORE_STATE"; }
    profile_controls::_read() { cat "$SAVED"; }
    profile_controls::_write() {
        printf '%s\n' "$2" >"$SAVED"
        chmod 0600 "$SAVED"
    }
    profile_controls::firewall_baseline_available() { [[ -f $SAVED ]]; }
    profile_controls::firewall_reconcile_safe() { [[ ${UNSAFE_FIREWALL:-no} == no ]]; }
    profile_controls::_runtime_narrowed() { return 1; }
    profile_controls::snapshot() { cat "$LIVE"; }
    profile_controls::preflight() { printf 'preflight %s\n' "$*" >>"$CALLS"; }
    profile_controls::_expiry_ready() { :; }
    profile_controls::_firewall_verified() { [[ $1 == "$(cat "$LIVE")" ]]; }
    test_edit() {
        printf 'group %s %s\n' "$2" "$1" >>"$CALLS"
        [[ $FAIL_APPLY == no || $2 == delete ]] || return 1
        jq -c --arg action "$2" --argjson selected "$1" '
            if $action=="delete" then .rules -= $selected.rules else .rules += $selected.rules end' "$LIVE" >"$LIVE.next" &&
            mv "$LIVE.next" "$LIVE"
    }
    profile_controls::_permanent_rules() { test_edit "$2" "$3"; }
    profile_firewall::temporary_apply() { test_edit "$1" "$2"; }
    profile_controls::apply() {
        local policy desired before
        printf 'apply %s\n' "$*" >>"$CALLS"
        policy=$(profiles::get "$2" firewall) || return 1
        printf '%s\n' "$policy" >"$LIVE"
        if [[ $FAIL_APPLY == yes || ($FAIL_APPLY == once && ! -e $BATS_TEST_TMPDIR/failed-once) ]]; then
            : >"$BATS_TEST_TMPDIR/failed-once"
            return 1
        fi
        desired=$(profile_controls::_hash <<<"$policy") || return 1
        before='{"rules":[]}'
        if [[ -f $SAVED ]]; then before=$(jq -c .before "$SAVED"); fi
        jq -cn --arg desired "$desired" --argjson before "$before" --argjson policy "$policy" \
            '{schema:1,before:$before,desired:$desired,expected:$desired,observed:$policy,policy:$policy}' >"$SAVED"
        chmod 0600 "$SAVED"
    }
    profile_controls::restore() {
        printf 'restore %s\n' "$1" >>"$CALLS"
        [[ $FAIL_RESTORE != yes ]] || return 1
        printf '{"rules":[]}\n' >"$LIVE"
        rm -f "$SAVED"
    }
    profile_controls::verify() {
        local profile desired current
        profile=$(profiles::active firewall) || return 1
        [[ $profile != unmanaged ]] || {
            printf '{"state":"unknown"}\n'
            return
        }
        desired=$(profiles::get "$profile" firewall) || return 1
        current=$(cat "$LIVE") || return 1
        if [[ $desired == "$current" ]]; then
            printf '{"state":"active","summary":"Verified native policy matches."}\n'
        else
            printf '{"state":"partial","summary":"Saved changes are not active."}\n'
        fi
    }
    profile_controls::firewall_observe() {
        if [[ $(profiles::get "$1" firewall) == "$(cat "$LIVE")" ]]; then
            printf '{"state":"active","summary":"Verified native policy matches."}\n'
        else
            printf '{"state":"partial","summary":"Native rules differ from the selected policy."}\n'
        fi
    }
    profiles::_save "$(profiles::_defaults)"
    profiles::_result firewall applied 'Test policy' home
    profile_controls::apply firewall home
    : >"$CALLS"
}

@test 'access validates bounded ports identifiers sources and actions' {
    run access::validate allow home 80,443 tcp 192.168.1.0/24 wlan0 60
    [ "$status" -eq 0 ]
    run access::validate update home g1-2-3 443 tcp ::1 lo 0
    [ "$status" -eq 0 ]
    for ports in '80,80' '0' '01' '65536' '80,' '80;id' '-p' ''; do
        run access::validate allow home "$ports" tcp any any 60
        [ "$status" -ne 0 ]
    done
    for id in '../rules' 'g1-2-3;id' 'r1-2' 'g1-2-123456'; do
        run access::validate revoke home "$id"
        [ "$status" -ne 0 ]
    done
    run access::validate allow home 80 tcp 192.168.1.999/24 any 60
    [ "$status" -ne 0 ]
}

@test 'permanent writer keeps independent groups separate and chunks only at the UFW limit' {
    source "$BATS_TEST_DIRNAME/../src/lib/profile_controls.sh"
    ufw() { printf '%s\n' "$*" >>"$CALLS"; }
    local count policy
    for count in 1 2 15 16 32; do
        policy=$(jq -cn --argjson count "$count" '{rules:[range($count;0;-1) |
            {group:"g1-2-3",id:("r1-2-"+tostring),protocol:"udp",port:.,source:"any",interface:"any",expires_at:0}]}')
        : >"$CALLS"
        profile_controls::_permanent_rules office "$policy" add
        [ "$(wc -l <"$CALLS")" -eq $(((count + 14) / 15)) ]
        [ "$(awk '{print $10}' "$CALLS" | paste -sd,)" = "$(seq -s, 1 "$count")" ]
    done
    : >"$CALLS"
    policy=$(jq -c '.rules |= (.[0:4] | .[0].group="g2-2-2" | .[1].expires_at=9999)' <<<"$policy")
    profile_controls::_permanent_rules office "$policy"
    [ "$(wc -l <"$CALLS")" -eq 2 ]
    grep -Fx 'allow in proto udp from any to any port 29,30 comment OctoShield:office:g1-2-3' "$CALLS"
    grep -Fx 'allow in proto udp from any to any port 32 comment OctoShield:office:g2-2-2' "$CALLS"
}

@test 'permanent web edits delete the verified native list or the legacy singles at the selected scope' {
    source "$BATS_TEST_DIRNAME/../src/lib/profile_controls.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/profile_firewall_verify.sh"
    ufw() { printf '%s\n' "$*" >>"$CALLS"; }
    local group native saved
    group=$(jq -cn '{rules:[443,80]|map({group:"g1-2-3",id:("r1-2-"+tostring),protocol:"tcp",port:.,
        source:"2001:db8::/64",interface:"wlan0",expires_at:0})}')
    native='-A ufw6-user-input -s 2001:db8::/64 -i wlan0 -p tcp -m multiport --dports 80,443 -j ACCEPT'
    saved=$(jq -cn --arg native "$native" '{observed:{ipv6:$native}}')
    profile_controls::_permanent_rules home "$group" delete "$saved"
    [ "$(cat "$CALLS")" = '--force delete allow in on wlan0 proto tcp from 2001:db8::/64 to any port 80,443' ]
    : >"$CALLS"
    saved=$(jq -cn --arg other "${native/wlan0/eth0}" --arg a "${native/-m multiport --dports 80,443/--dport 80}" \
        --arg b "${native/-m multiport --dports 80,443/--dport 443}" '{observed:{ipv6:([$other,$a,$b]|join("\n"))}}')
    profile_controls::_permanent_rules home "$group" delete "$saved"
    [ "$(awk '{print $NF}' "$CALLS" | paste -sd,)" = '80,443' ]
    [ "$(wc -l <"$CALLS")" -eq 2 ]
}

@test 'web preset becomes one live group and its deadline begins after approval' {
    run access::dispatch allow home 80,443 tcp 192.168.1.0/24 wlan0 60
    [ "$status" -eq 0 ]
    document=$(profiles::state)
    jq -e '.profiles.home.firewall.rules|length==2 and (map(.expires_at)|unique)==[5600] and (map(.group)|unique|length)==1' <<<"$document"
    run access::list
    [ "$status" -eq 0 ]
    jq -e '.profile=="home" and .state=="active" and (.rules|length)==1 and .rules[0].ports=="80,443" and .rules[0].label=="Web server (HTTP + HTTPS)" and .rules[0].state=="active"' <<<"$output"
    [ "$(grep -c '^group add ' "$CALLS")" -eq 1 ]
    run ! grep -q '^apply ' "$CALLS"
}

@test 'declining review leaves saved and live policy unchanged' {
    before=$(profiles::state)
    native=$(cat "$LIVE")
    CONFIRM=no
    run access::dispatch allow home 80,443 tcp 192.168.1.0/24 wlan0 60
    [ "$status" -ne 0 ]
    [ "$(profiles::state)" = "$before" ]
    [ "$(cat "$LIVE")" = "$native" ]
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'revoke closes the complete web permission and retains unrelated grants' {
    access::dispatch allow home 22 tcp 192.168.1.10 wlan0 0
    access::dispatch allow home 80,443 tcp 192.168.1.0/24 wlan0 60
    identifier=$(access::list | jq -r '.rules[]|select(.ports=="80,443")|.id')
    run access::dispatch revoke home "$identifier"
    [ "$status" -eq 0 ]
    jq -e '.rules|length==1 and .[0].port==22' "$LIVE"
    [ "$(profiles::get home firewall.rules | jq length)" -eq 1 ]
}

@test 'editing an existing standalone rule replaces it with one grouped permission' {
    profiles::dispatch rule-add home 80 tcp 192.168.1.0/24 wlan0 0
    profile_controls::apply firewall home
    identifier=$(profiles::get home firewall.rules | jq -r '.[0].id')
    run access::dispatch update home "$identifier" 80,443 tcp 192.168.2.0/24 eth0 30
    [ "$status" -eq 0 ]
    jq -e '.rules|length==2 and all(.[];.source=="192.168.2.0/24" and .interface=="eth0" and .expires_at==3800) and (map(.group)|unique|length)==1' "$LIVE"
}

@test 'failed targeted addition leaves previous saved and live rules intact without replay' {
    access::dispatch allow home 22 tcp 192.168.1.10 wlan0 0
    before=$(profiles::state)
    native=$(cat "$LIVE")
    FAIL_APPLY=once
    run access::dispatch allow home 80,443 tcp any any 0
    [ "$status" -ne 0 ]
    [[ $output == *'Closure unconfirmed'* ]]
    [ "$(profiles::state | jq -c .profiles)" = "$(jq -c .profiles <<<"$before")" ]
    run ! grep -q '^apply ' "$CALLS"
    [ "$(cat "$LIVE")" = "$native" ]
}

@test 'failed replacement never reopens the revoked group or replays the firewall' {
    access::dispatch allow home 22 tcp any any 0
    access::dispatch allow home 80,443 tcp any any 0
    identifier=$(jq -r '.rules[-1].group' "$LIVE")
    FAIL_APPLY=yes
    run access::dispatch update home "$identifier" 8080 tcp any any keep
    [ "$status" -ne 0 ]
    [[ $output == *'Closure unconfirmed'* ]]
    jq -e '[.rules[].port]==[22]' "$LIVE"
    run ! grep -q '^apply ' "$CALLS"
    [ "$(profiles::state | jq -r .results.firewall.status)" = failed ]
}

@test 'an unverified successful command never reports active or replays policy' {
    profile_controls::_permanent_rules() { :; }
    run access::dispatch allow home 80,443 tcp any any 0
    [ "$status" -ne 0 ]
    profiles::state | jq -e '.results.firewall.status=="failed" and .profiles.home.firewall.rules==[]'
    jq -e '.rules==[]' "$LIVE"
    run ! grep -q '^apply ' "$CALLS"
}

@test 'failed first adoption restores the original native baseline' {
    profiles::_save "$(profiles::_defaults)"
    rm -f "$SAVED"
    before=$(profiles::state)
    FAIL_APPLY=once
    run access::dispatch allow home 80,443 tcp 192.168.1.0/24 eth0 0
    [ "$status" -ne 0 ]
    grep -qx 'restore firewall' "$CALLS"
    [ "$(profiles::state)" = "$before" ]
    [ "$(cat "$LIVE")" = '{"rules":[]}' ]
}

@test 'pending unrelated edits and another selected profile cannot silently activate' {
    profiles::dispatch rule-add home 9000 tcp any any 0
    before=$(profiles::state)
    run access::dispatch allow home 80 tcp 192.168.1.0/24 wlan0 0
    [ "$status" -ne 0 ]
    [[ $output == *'saved changes awaiting Apply'* ]]
    [ "$(profiles::state)" = "$before" ]
    run access::dispatch allow conference 80 tcp any any 0
    [ "$status" -ne 0 ]
    [[ $output == *'Firewall currently uses home'* ]]
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'a native change during confirmation invalidates the reviewed change' {
    before=$(profiles::state)
    CHANGE_DURING_REVIEW=yes
    run access::dispatch allow home 80 tcp 192.168.1.0/24 wlan0 0
    [ "$status" -ne 0 ]
    [[ $output == *'changed during review'* ]]
    [ "$(profiles::state)" = "$before" ]
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'first adoption runs firewall preflight before consent and keeps cancellation read-only' {
    profiles::_save "$(profiles::_defaults)"
    rm -f "$SAVED"
    before=$(profiles::state)
    CONFIRM=no
    run access::dispatch allow home 80,443 tcp 192.168.1.0/24 eth0 0
    [ "$status" -ne 0 ]
    [ "$(head -n2 "$CALLS")" = $'preflight firewall home\nconfirm' ]
    [ "$(profiles::state)" = "$before" ]
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'expired group is shown expired rather than claimed live' {
    access::dispatch allow home 80,443 tcp 192.168.1.0/24 wlan0 1
    printf '2061\n' >"$CLOCK"
    run access::list
    [ "$status" -eq 0 ]
    jq -e '.rules[0].state=="expired"' <<<"$output"
}

@test 'legacy office firewall uses the effective managed profile path' {
    access::dispatch() { printf 'access %s\n' "$*"; }
    run office::firewall 443 192.168.1.0/24
    [ "$status" -eq 0 ]
    [ "$output" = 'access allow home 443 tcp 192.168.1.0/24 any 0' ]
}

@test 'profile schema accepts bounded groups and refuses unrecognized metadata' {
    access::dispatch allow home 80,443 tcp 192.168.1.0/24 wlan0 0
    document=$(profiles::state)
    run profiles::_validate_document <<<"$(jq '.profiles.home.firewall.rules[0].group="../escape"' <<<"$document")"
    [ "$status" -ne 0 ]
    run profiles::_validate_document <<<"$(jq '.profiles.home.firewall.rules[0].command="anything"' <<<"$document")"
    [ "$status" -ne 0 ]
    run profiles::_validate_document <<<"$(jq '.profiles.home.firewall.rules[0].source="any"' <<<"$document")"
    [ "$status" -ne 0 ]
}

@test 'unmanaged default selection remains usable after deleting the home preset' {
    profiles::_save "$(profiles::_defaults)"
    rm -f "$SAVED"
    profiles::_save "$(profiles::state | jq -c 'del(.profiles.home)')"
    run access::list
    [ "$status" -eq 0 ]
    jq -e '.profile=="conference" and .managed==false' <<<"$output"
}

@test 'repeated allow cannot create an identical or narrower permission' {
    access::dispatch allow home 80,443 tcp 192.168.1.0/24 wlan0 0
    access::dispatch allow home 443 tcp 2001:db8::/64 any 0
    before=$(profiles::state)
    : >"$CALLS"
    for address in 192.168.1.0/24 192.168.1.64/26 192.168.1.8 2001:0DB8::5; do
        run access::dispatch allow home 443 tcp "$address" wlan0 60
        [ "$status" -ne 0 ]
        [[ $output == *'Edit that permission instead'* ]]
    done
    [ "$(profiles::state)" = "$before" ]
    [ ! -s "$CALLS" ]
    access::dispatch allow home 443 tcp 192.168.2.8 wlan0 60
}

@test 'a saved failure remains blocked while actual healthy findings and recovery are visible' {
    profiles::_result firewall failed 'A previous verification failed.'
    before=$(profiles::state)
    run access::list home
    [ "$status" -eq 0 ]
    jq -e '.ready==false and .state=="failed" and .assigned_profile=="home" and
        .recovery.reason=="incomplete" and .recovery.last_result=="failed" and
        .recovery.observed.state=="active" and .recovery.can_apply and .recovery.can_restore' <<<"$output"
    [ "$(profiles::state)" = "$before" ]
    run access::dispatch allow home 80,443 tcp 192.168.1.0/24 wlan0 0
    [ "$status" -ne 0 ]
    [[ $output == *'saved result, not a running operation'* ]]
    [ "$(profiles::state)" = "$before" ]
}

@test 'reviewed recovery reapplies only the selected saved firewall without adding a draft permission' {
    profiles::_result firewall failed 'Failed earlier.'
    before=$(profiles::state)
    run access::dispatch recover home
    [ "$status" -eq 0 ]
    jq -e '.results.firewall.status=="applied" and .profiles.home.firewall.rules==[]' <<<"$(profiles::state)"
    [ "$(jq -c '.profiles' <<<"$(profiles::state)")" = "$(jq -c '.profiles' <<<"$before")" ]
    grep -qx 'apply firewall home' "$CALLS"
    run access::list home
    jq -e '.ready==true and .recovery.reason=="ready"' <<<"$output"
    access::dispatch allow home 80,443 tcp 192.168.1.0/24 wlan0 0
    [ "$(profiles::get home firewall.rules | jq length)" -eq 2 ]
}

@test 'declined recovery preserves the failed result and original tracking evidence' {
    profiles::_result firewall failed 'Failed earlier.'
    before=$(profiles::state)
    saved=$(cat "$SAVED")
    CONFIRM=no
    run access::dispatch recover home
    [ "$status" -ne 0 ]
    [ "$(profiles::state)" = "$before" ]
    [ "$(cat "$SAVED")" = "$saved" ]
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'a changed firewall during recovery confirmation is preserved before any application' {
    profiles::_result firewall failed 'Failed earlier.'
    before=$(profiles::state)
    CHANGE_DURING_REVIEW=yes
    run access::dispatch recover home
    [ "$status" -ne 0 ]
    [[ $output == *'changed during review'* ]]
    [ "$(profiles::state)" = "$before" ]
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'failed recovery never clears its outcome or permits the next grant' {
    profiles::_result firewall failed 'Failed earlier.'
    FAIL_APPLY=yes
    run access::dispatch recover home
    [ "$status" -ne 0 ]
    [ "$(profiles::state | jq -r .results.firewall.status)" = failed ]
    run access::list home
    jq -e '.ready==false and .recovery.last_result=="failed"' <<<"$output"
}

@test 'restore is accessible after failure and only resets the firewall assignment' {
    profiles::_result firewall failed 'Failed earlier.'
    profiles::_result network applied 'Network retained.' office
    run access::dispatch restore
    [ "$status" -eq 0 ]
    [ "$(profiles::active firewall)" = unmanaged ]
    [ "$(profiles::active network)" = office ]
    grep -qx 'restore firewall' "$CALLS"
    run access::list home
    jq -e '.ready==true and .recovery.reason=="unmanaged" and .recovery.can_restore==false' <<<"$output"
}

@test 'recovery capabilities do not conceal native drift or missing evidence' {
    printf '{"external":true}\n' >"$LIVE"
    run access::list home
    jq -e '.ready==false and .recovery.reason=="drift" and .recovery.can_apply==false and
        .recovery.can_restore==false and .recovery.can_reconcile==true' <<<"$output"
    run access::dispatch recover home
    [ "$status" -ne 0 ]
    UNSAFE_FIREWALL=yes
    run access::list home
    jq -e '.recovery.can_reconcile==false' <<<"$output"
    profile_controls::firewall_baseline_available() { return 1; }
    run access::list home
    jq -e '.recovery.reason=="unavailable" and .ready==false and .recovery.can_apply==false and .recovery.can_restore==false' <<<"$output"
}

access_reconcile_fixture() {
    [[ $EUID == 0 ]] || skip 'Configuration review uses root-owned fixture files.'
    local original changed desired
    PROFILE_ETC="$BATS_TEST_TMPDIR/etc"
    mkdir -p "$PROFILE_ETC/ufw" "$PROFILE_ETC/default"
    printf 'IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\n' >"$PROFILE_ETC/default/ufw"
    printf 'ENABLED=yes\n' >"$PROFILE_ETC/ufw/ufw.conf"
    printf '# Current permanent configuration\n' >"$PROFILE_ETC/ufw/user.rules"
    original=$(jq -cn --arg config "$(printf '%064d' 0)" '{config:$config,status:"Status: active",ipv4:"-A ufw-before-input -j ufw-user-input",ipv6:"-A ufw6-before-input -j ufw6-user-input"}')
    changed=$(jq -c '.ipv4+="\n-A ufw-user-input -p tcp --dport 9000 -j ACCEPT"' <<<"$original")
    desired=$(profiles::get home firewall | profile_controls::_hash)
    jq -cn --argjson before "$original" --arg desired "$desired" --arg expected "$(profile_controls::_hash <<<"$original")" \
        '{schema:1,before:$before,observed:$before,expected:$expected,desired:$desired,policy:{rules:[]}}' >"$SAVED"
    printf '%s\n' "$changed" >"$LIVE"
}

@test 'reconciliation reviews real fixture evidence without applying rules or replacing the original baseline' {
    access_reconcile_fixture
    before=$(cat "$SAVED")
    live=$(cat "$LIVE")
    run access::dispatch reconcile home
    [ "$status" -eq 0 ]
    [[ $output == *'--dport 9000'* && $output == *'Current configuration file:'* ]]
    [ "$(cat "$LIVE")" = "$live" ]
    [ "$(jq -c '{before,desired,policy}' "$SAVED")" = "$(jq -c '{before,desired,policy}' <<<"$before")" ]
    [ "$(jq -r .expected "$SAVED")" = "$(profile_controls::_hash <<<"$live")" ]
    [ "$(profiles::state | jq -r .results.firewall.status)" = pending ]
    run access::dispatch allow home 80 tcp any any 0
    [ "$status" -ne 0 ]
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'cancelled reconciliation leaves the tracking record and failed outcome untouched' {
    access_reconcile_fixture
    profiles::_result firewall failed 'Failed earlier.'
    before=$(cat "$SAVED")
    document=$(profiles::state)
    CONFIRM=no
    run access::dispatch reconcile home
    [ "$status" -ne 0 ]
    [ "$(cat "$SAVED")" = "$before" ]
    [ "$(profiles::state)" = "$document" ]
}

@test 'native edits during reconciliation review or backup are never accepted' {
    access_reconcile_fixture
    before=$(cat "$SAVED")
    CHANGE_DURING_REVIEW=yes
    run access::dispatch reconcile home
    [ "$status" -ne 0 ]
    [[ $output == *'changed during review'* ]]
    [ "$(cat "$SAVED")" = "$before" ]
    access_reconcile_fixture
    CHANGE_DURING_REVIEW=no
    core::backup() { printf '{"late":true}\n' >"$LIVE"; }
    run access::dispatch reconcile home
    [ "$status" -ne 0 ]
    [[ $output == *'changed while preparing'* ]]
    [ "$(cat "$SAVED")" = "$before" ]
}

@test 'reconciliation refuses unsafe hooks malformed observations and unsafe configuration files' {
    access_reconcile_fixture
    before=$(cat "$SAVED")
    UNSAFE_FIREWALL=yes
    run access::dispatch reconcile home
    [ "$status" -ne 0 ]
    UNSAFE_FIREWALL=no
    jq '.observed.ipv4=null' "$SAVED" >"$SAVED.new"
    mv "$SAVED.new" "$SAVED"
    run access::dispatch reconcile home
    [ "$status" -ne 0 ]
    [[ $output == *'cannot be fully previewed safely'* ]]
    printf '%s\n' "$before" >"$SAVED"
    chmod 0666 "$PROFILE_ETC/ufw/user.rules"
    run access::dispatch reconcile home
    [ "$status" -ne 0 ]
    [ "$(cat "$SAVED")" = "$before" ]
    run grep -q '^confirm' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'failed configuration reads stop reconciliation before confirmation or tracking changes' {
    access_reconcile_fixture
    before=$(cat "$SAVED")
    document=$(profiles::state)
    cat() {
        [[ ${*: -1} != "$PROFILE_ETC/ufw/user.rules" ]] || return 1
        command cat "$@"
    }
    run access::dispatch reconcile home
    [ "$status" -ne 0 ]
    [[ $output == *'cannot be fully previewed safely'* ]]
    [ "$(cat "$SAVED")" = "$before" ]
    [ "$(profiles::state)" = "$document" ]
    run grep -q '^confirm' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'transaction history is offered only for a valid accessible private action record' {
    CORE_TRANSACTION=20261025T113206Z-1749361
    profiles::_result firewall failed 'Native change failed.'
    run access::list home
    jq -e '.recovery.transaction==""' <<<"$output"
    install -d -m 0700 "$CORE_STATE/backups/$CORE_TRANSACTION"
    printf 'Failure details\n' >"$CORE_STATE/backups/$CORE_TRANSACTION/actions.log"
    chmod 0600 "$CORE_STATE/backups/$CORE_TRANSACTION/actions.log"
    run access::list home
    jq -e --arg id "$CORE_TRANSACTION" '.recovery.transaction==$id' <<<"$output"
    profiles::public_status | jq -e '.results.firewall|has("transaction")|not'
}

@test 'an unapplied replacement draft never hides the verified live permission or opens on revoke' {
    access::dispatch allow home 80,443 tcp 192.0.2.0/24 eth0 60
    identifier=$(jq -r '.rules[0].group' "$LIVE")
    profiles::_save "$(profiles::state | jq -c '.profiles.home.firewall.rules=[]')"
    profiles::dispatch rule-add home 8080 tcp any any 0
    draft=$(profiles::get home firewall)
    run access::list home
    [ "$status" -eq 0 ]
    jq -e '(.ready|not) and (.rules|length)==2 and .rules[0].ports=="80,443" and
      .rules[0].state=="active" and .rules[1].ports=="8080" and .rules[1].state=="pending"' <<<"$output"
    : >"$CALLS"
    run access::dispatch revoke home "$identifier"
    [ "$status" -eq 0 ]
    [ "$(profiles::get home firewall)" = "$draft" ]
    jq -e '.rules==[]' "$LIVE"
    jq -e '.policy.rules==[]' "$SAVED"
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'the stopped observer blocks new grants but permits verified early withdrawal' {
    access::dispatch allow home 80 tcp 192.0.2.0/24 eth0 60
    access::dispatch allow home 443 tcp 192.0.2.0/24 eth0 30
    identifier=$(jq -r '.rules[0].group' "$LIVE")
    profile_controls::_expiry_ready() { return 1; }
    profile_controls::firewall_observe() { printf '%s\n' '{"state":"partial","summary":"Observer stopped."}'; }
    run access::list home
    [ "$status" -eq 0 ]
    jq -e '(.ready|not) and all(.rules[];.state=="active")' <<<"$output"
    run access::dispatch allow home 22 tcp any any 30
    [ "$status" -ne 0 ]
    run access::dispatch revoke home "$identifier"
    [ "$status" -eq 0 ]
    jq -e '.rules|length==1 and .[0].port==443 and .[0].expires_at==3800' "$LIVE"
    [ "$(profiles::get home firewall)" = "$(cat "$LIVE")" ]
}

@test 'revoke refuses native drift cancellation and changed evidence without changing the profile' {
    access::dispatch allow home 22 tcp any any 0
    identifier=$(jq -r '.rules[0].group' "$LIVE")
    before=$(profiles::state)
    native=$(cat "$LIVE")
    CONFIRM=no
    run access::dispatch revoke home "$identifier"
    [ "$status" -ne 0 ]
    [ "$(cat "$LIVE")" = "$native" ]
    CONFIRM=yes
    CHANGE_DURING_REVIEW=yes
    run access::dispatch revoke home "$identifier"
    [ "$status" -ne 0 ]
    [ "$(profiles::state)" = "$before" ]
    CHANGE_DURING_REVIEW=no
    run access::dispatch revoke home "$identifier"
    [ "$status" -ne 0 ]
    [ "$(profiles::state)" = "$before" ]
    [ "$(cat "$LIVE")" = '{"external":true}' ]
}

@test 'an edited temporary permission keeps the exact deadline unless changed explicitly' {
    access::dispatch allow home 80 tcp any any 60
    identifier=$(jq -r '.rules[0].group' "$LIVE")
    core::confirm() { printf '2400\n' >"$CLOCK"; }
    run access::dispatch update home "$identifier" 443 tcp any any keep
    [ "$status" -eq 0 ]
    jq -e '.rules|length==1 and .[0].port==443 and .[0].expires_at==5600' "$LIVE"
    core::confirm() { printf '5600\n' >"$CLOCK"; }
    run access::dispatch update home "$identifier" 80 tcp any any keep
    [ "$status" -ne 0 ]
    jq -e '.rules[0].port==443 and .rules[0].expires_at==5600' "$LIVE"
    run access::validate allow home 80 tcp any any keep
    [ "$status" -ne 0 ]
}

@test 'revoke verifies readback and never replays the saved policy on failure' {
    access::dispatch allow home 443 tcp any any 0
    identifier=$(jq -r '.rules[0].group' "$LIVE")
    : >"$CALLS"
    profile_controls::_permanent_rules() { :; }
    run access::dispatch revoke home "$identifier"
    [ "$status" -eq 5 ]
    [[ $output == *'Closure unconfirmed'* ]]
    profiles::state | jq -e '.results.firewall.status=="failed"'
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}

# Two saved networks can reuse the same private subnet on the same device.
mock_lan() {
    selected=11111111-1111-1111-1111-111111111111
    other=22222222-2222-2222-2222-222222222222
    active_lan="$selected"
    connections::_active() { printf '%s:wlan0\n%s:eth0\n' "$active_lan" "$other"; }
    connections::_physical() { [[ $1 == wlan0 ]]; }
    connections::_link() {
        grep -Fxq "$1:wlan0" <<<"$2" || return 1
        jq -cn --arg uuid "$1" '{uuid:$uuid,interface:"wlan0",active:true,active_known:true,
          lan_candidate:true,subnets:["192.168.1.0/24"]}'
    }
}

@test 'LAN grants recheck active UUID, exact subnet and interface without changing saved scope' {
    mock_lan
    run access::validate allow home 80 tcp 192.168.1.0/24 wlan0@bogus 60
    [ "$status" -ne 0 ]
    run access::dispatch allow home 80 tcp 192.168.0.0/16 "wlan0@$selected" 60
    [ "$status" -ne 0 ]
    run access::dispatch allow home 80 tcp 192.168.1.0/24 "eth0@$selected" 60
    [ "$status" -ne 0 ]
    run access::dispatch allow home 80 tcp 192.168.1.0/24 "wlan0@$selected" 60
    [ "$status" -eq 0 ]
    jq -e '.rules[0].interface=="wlan0" and .rules[0].expires_at==5600' "$LIVE"
    [ "$(grep -c '^confirm' "$CALLS")" -eq 1 ]
    access::list | jq -e '(.networks|length)==1 and .networks[0].interface=="wlan0" and .networks[0].subnets==["192.168.1.0/24"]'
    access::list | jq -e '.checked_at==2000 and .rules[0].interface=="wlan0"'
}

@test 'LAN changes during review and application cannot silently retarget a grant' {
    mock_lan
    before=$(profiles::state)
    core::confirm() { active_lan="$other"; }
    run access::dispatch allow home 80 tcp 192.168.1.0/24 "wlan0@$selected" 60
    [ "$status" -ne 0 ]
    [[ $output == *'selected connection'* ]]
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
    [ "$(profiles::state)" = "$before" ]
    core::confirm() { :; }
    profile_controls::_firewall_verified() {
        touch "$BATS_TEST_TMPDIR/switched"
        [[ $1 == "$(cat "$LIVE")" ]]
    }
    connections::_active() {
        if [[ -e $BATS_TEST_TMPDIR/switched ]]; then active_lan="$other"; fi
        printf '%s:wlan0\n' "$active_lan"
    }
    run access::dispatch allow home 80 tcp 192.168.1.0/24 "wlan0@$selected" 60
    [ "$status" -ne 0 ]
    [[ $output == *'new permission was withdrawn'* ]]
    [ "$(profiles::state | jq -c .profiles)" = "$(jq -c .profiles <<<"$before")" ]
    run ! grep -q '^apply ' "$CALLS"
    jq -e '.rules==[]' "$LIVE"
}

@test 'a pending operation stays pending when a verified permission is withdrawn' {
    access::dispatch allow home 22 tcp any any 0
    identifier=$(jq -r '.rules[0].group' "$LIVE")
    profiles::_result firewall pending 'Pending review'
    access::list | jq -e '(.ready|not) and .rules[0].state=="active"'
    : >"$CALLS"
    access::dispatch revoke home "$identifier"
    profiles::state | jq -e '.results.firewall.status=="pending"'
    jq -e '.rules==[]' "$LIVE"
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'revoking a permanent grant never reopens timed permissions ended by a native reload' {
    access::dispatch allow home 22 tcp any any 0
    identifier=$(jq -r '.rules[0].group' "$LIVE")
    access::dispatch allow home 80,443 tcp 192.0.2.0/24 eth0 60
    : >"$CALLS"
    profile_controls::_permanent_rules() {
        test_edit "$2" "$3" || return 1
        jq -c '.rules|=map(select(.expires_at==0))' "$LIVE" >"$LIVE.next" && mv "$LIVE.next" "$LIVE"
    }
    run access::dispatch revoke home "$identifier"
    [ "$status" -eq 0 ]
    [[ $output == *'ended early'* ]]
    jq -e '.rules==[]' "$LIVE"
    jq -e '.policy.rules==[]' "$SAVED"
    access::list | jq -e '(.ready|not) and .rules[0].state=="pending" and .rules[0].ports=="80,443" and .rules[0].expires_at==5600'
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'first adoption withdraws the verified group before an original firewall restore can be declined' {
    mock_lan
    profiles::_save "$(profiles::_defaults)"
    profiles::dispatch rule-add home 22 tcp 192.0.2.1 eth0 0
    before=$(profiles::get home firewall)
    rm -f "$SAVED"
    profile_controls::verify() {
        touch "$BATS_TEST_TMPDIR/switched"
        printf '{"state":"active"}\n'
    }
    connections::_active() {
        if [[ -e $BATS_TEST_TMPDIR/switched ]]; then active_lan="$other"; fi
        printf '%s:wlan0\n' "$active_lan"
    }
    profile_controls::restore() {
        printf 'review baseline\n' >>"$CALLS"
        cp "$LIVE" "$BATS_TEST_TMPDIR/at-review"
        return 3
    }
    run access::dispatch allow home 80,443 tcp 192.168.1.0/24 "wlan0@$selected" 60
    [ "$status" -ne 0 ]
    [ "$(cat "$BATS_TEST_TMPDIR/at-review")" = "$before" ]
    [ "$(cat "$LIVE")" = "$before" ]
    [ "$(profiles::get home firewall)" = "$before" ]
    jq -e --argjson before "$before" '.policy==$before and .before.rules==[]' "$SAVED"
    access::list home | jq -e '.recovery.can_restore and .recovery.last_result=="failed" and
        (.recovery.message|contains("withdrawn"))'
    [ "$(grep -c '^apply ' "$CALLS")" -eq 1 ]
}

@test 'first adoption reports unconfirmed closure if the removal cannot be verified' {
    profiles::_save "$(profiles::_defaults)"
    rm -f "$SAVED"
    profile_controls::verify() { printf '{"state":"partial"}\n'; }
    profile_controls::_permanent_rules() { :; }
    FAIL_RESTORE=yes
    run access::dispatch allow home 80,443 tcp 192.168.1.0/24 eth0 0
    [ "$status" -ne 0 ]
    [[ $output == *'Closure unconfirmed'* ]]
    jq -e '.rules|length==2' "$LIVE"
    access::list home | jq -e '.recovery.can_restore and .recovery.last_result=="failed" and
        (.recovery.message|contains("Closure unconfirmed"))'
}

@test 'failed deletion can be retried only while the unchanged live grant still verifies' {
    access::dispatch allow home 80,443 tcp 192.0.2.0/24 eth0 60
    identifier=$(jq -r '.rules[0].group' "$LIVE")
    : >"$CALLS"
    profile_firewall::temporary_apply() { return 1; }
    run access::dispatch revoke home "$identifier"
    [ "$status" -ne 0 ]
    [[ $output == *'Closure unconfirmed'* ]]
    access::list home | jq -e '(.ready|not) and .state=="failed" and .rules[0].state=="active"'
    profile_firewall::temporary_apply() { test_edit "$1" "$2"; }
    run access::dispatch revoke home "$identifier"
    [ "$status" -eq 0 ]
    jq -e '.rules==[]' "$LIVE"
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}

# Model the NetworkManager process and each distinct activation separately.
mock_activation() {
    source "$BATS_TEST_DIRNAME/../src/lib/connections.sh"
    mock_lan
    mock_generation=11111111111111111111111111111111
    activation_id=7
    link_state=activated
    connections::_run() {
        case "$1" in
            systemctl) printf '%s\n' "$mock_generation" ;;
            nmcli)
                [[ $link_state != unreadable ]] || return 1
                printf '%s:wlan0:%s:/org/freedesktop/NetworkManager/ActiveConnection/%s\n' "$selected" "$link_state" "$activation_id"
                printf '%s:eth0:activated:/org/freedesktop/NetworkManager/ActiveConnection/3\n' "$other"
                ;;
            *) return 1 ;;
        esac
    }
    core::try_begin() { printf 'lock\n' >>"$CALLS"; }
}

@test 'disconnect cleanup requires a guided LAN and a positive bounded lifetime' {
    mock_activation
    for duration in 0+disconnect keep+disconnect 010+disconnect 10081+disconnect 30+disconnect+disconnect; do
        run access::validate allow home 80 tcp 192.168.1.0/24 "wlan0@$selected" "$duration"
        [ "$status" -ne 0 ]
    done
    run access::validate allow home 80 tcp 192.168.1.0/24 wlan0 30+disconnect
    [ "$status" -ne 0 ]
    link_state=unreadable
    run access::dispatch allow home 80 tcp 192.168.1.0/24 "wlan0@$selected" 60+disconnect
    [ "$status" -ne 0 ]
    jq -e '.rules==[]' "$LIVE"
}

@test 'a reconnect during review with the same UUID cannot substitute a new activation' {
    mock_activation
    core::confirm() { activation_id=8; }
    run access::dispatch allow home 80 tcp 192.168.1.0/24 "wlan0@$selected" 60+disconnect
    [ "$status" -ne 0 ]
    [[ $output == *'unverifiable connection'* ]]
    jq -e '.rules==[]' "$LIVE"
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'disconnect removes only the ended group and preserves timed grants, permanent grants and drafts' {
    mock_activation
    access::dispatch allow home 22 tcp any any 0
    access::dispatch allow home 8080 tcp 192.168.1.0/24 "wlan0@$selected" 60
    access::dispatch allow home 80,443 tcp 192.168.1.0/24 "wlan0@$selected" 60+disconnect
    access::list home | jq -e 'any(.rules[]; .ports=="80,443" and .stop_on_disconnect and .expires_at==5600)'
    profiles::dispatch rule-add home 9000 tcp any any 0
    profiles::_result firewall pending 'Retain this draft'
    : >"$CALLS"
    access::cleanup_disconnected
    [ ! -s "$CALLS" ]
    activation_id=8
    run access::check_activations "$(cat "$LIVE")"
    [ "$status" -ne 0 ]
    access::cleanup_disconnected
    jq -e '[.rules[].port]==[22,8080] and .rules[1].expires_at==5600' "$LIVE"
    profiles::state | jq -e '[.profiles.home.firewall.rules[].port]==[22,8080,9000] and .results.firewall.status=="pending"'
    access::cleanup_disconnected
    [ "$(grep -c '^lock' "$CALLS")" -eq 1 ]
    run grep -Eq '^apply |^confirm' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'guarded edit keeps the original expiry and activation and cannot silently retarget' {
    mock_activation
    access::dispatch allow home 80 tcp 192.168.1.0/24 "wlan0@$selected" 30+disconnect
    identifier=$(jq -r '.rules[0].group' "$LIVE")
    run access::dispatch update home "$identifier" 443 tcp 192.168.2.0/24 wlan0 keep
    [ "$status" -ne 0 ]
    access::dispatch update home "$identifier" 443 tcp 192.168.1.0/24 wlan0 keep
    jq -e '.rules[0] | .port==443 and .expires_at==3800 and (.activation|length)==64' "$LIVE"
    mock_generation=22222222222222222222222222222222
    access::cleanup_disconnected
    jq -e '.rules==[]' "$LIVE"
}

@test 'an unreadable activation closes opted-in access after a busy lock clears' {
    mock_activation
    access::dispatch allow home 443 tcp 192.168.1.0/24 "wlan0@$selected" 30+disconnect
    link_state=unreadable
    core::try_begin() { return 75; }
    run access::cleanup_disconnected
    [ "$status" -eq 75 ]
    jq -e '.rules|length==1' "$LIVE"
    core::try_begin() { :; }
    access::cleanup_disconnected
    jq -e '.rules==[]' "$LIVE"
    profiles::get home firewall | jq -e '.rules==[]'
}

@test 'a stale event cannot undo a fresh grant or overwrite external firewall changes' {
    mock_activation
    access::dispatch allow home 443 tcp 192.168.1.0/24 "wlan0@$selected" 30+disconnect
    link_state=deactivating
    printf '{"external":true}\n' >"$LIVE"
    run access::cleanup_disconnected
    [ "$status" -ne 0 ]
    profiles::state | jq -e '.results.firewall.status=="failed" and (.results.firewall.message|contains("Closure unconfirmed"))'
    jq -e '.external' "$LIVE"
}

@test 'reload cleanup reconciles an already closed group once and leaves unrelated timed drafts for explicit Apply' {
    mock_activation
    access::dispatch allow home 8080 tcp any any 60
    access::dispatch allow home 80,443 tcp 192.168.1.0/24 "wlan0@$selected" 60+disconnect
    profile_controls::_runtime_narrowed() { [[ $2 == '{"rules":[]}' ]]; }
    printf '{"rules":[]}\n' >"$LIVE"
    : >"$CALLS"
    activation_id=9
    access::cleanup_disconnected
    access::cleanup_disconnected
    [ "$(grep -c '^lock' "$CALLS")" -eq 1 ]
    jq -e '.policy.rules==[]' "$SAVED"
    profiles::get home firewall | jq -e '[.rules[].port]==[8080]'
    jq -e '.rules==[]' "$LIVE"
}

@test 'partial removal reports unconfirmed closure without replaying a draft or repeating failed transactions' {
    mock_activation
    access::dispatch allow home 80,443 tcp 192.168.1.0/24 "wlan0@$selected" 60+disconnect
    access::dispatch allow home 8080 tcp any any 60
    profile_firewall::temporary_apply() {
        jq -c '.rules|=map(select(.port!=80))' "$LIVE" >"$LIVE.next"
        mv "$LIVE.next" "$LIVE"
        return 1
    }
    : >"$CALLS"
    link_state=deactivating
    run access::cleanup_disconnected
    [ "$status" -ne 0 ]
    run access::cleanup_disconnected
    [ "$status" -ne 0 ]
    [ "$(grep -c '^lock' "$CALLS")" -eq 1 ]
    profiles::state | jq -e '.results.firewall.status=="failed" and (.results.firewall.message|contains("Closure unconfirmed"))'
    jq -e '[.rules[].port]==[443,8080] and all(.rules[];.expires_at==5600)' "$LIVE"
    run grep -q '^apply ' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'profile copies exclude activation-bound permissions and malformed groups are rejected' {
    mock_activation
    access::dispatch allow home 80,443 tcp 192.168.1.0/24 "wlan0@$selected" 60+disconnect
    doc=$(profiles::state)
    run profiles::_validate_document <<<"$(jq 'del(.profiles.home.firewall.rules[0].activation)' <<<"$doc")"
    [ "$status" -ne 0 ]
    run profiles::_validate_document <<<"$(jq '.profiles.home.firewall.rules[].expires_at=0' <<<"$doc")"
    [ "$status" -ne 0 ]
    profiles::dispatch create travel home
    profiles::get travel firewall | jq -e '.rules==[]'
}

@test 'targeted add edit and stop leave unrelated scopes and deadlines intact without a profile replay' {
    access::dispatch allow home 22 tcp 192.168.1.10 wlan0 0
    access::dispatch allow home 8080 tcp any any 30
    original=$(cat "$LIVE")
    access::dispatch allow home 80,443 tcp any any 0
    group=$(jq -er '.rules[-1].group' "$LIVE")
    access::dispatch update home "$group" 80,443 tcp 192.168.1.0/24 wlan0 keep
    before=$(cat "$CALLS")
    access::dispatch update home "$group" 443,80 tcp 192.168.1.0/24 wlan0 keep
    [ "$(cat "$CALLS")" = "$before" ]
    access::dispatch revoke home "$group"
    [ "$(cat "$LIVE")" = "$original" ]
    run grep -E '^(apply|preflight) ' "$CALLS"
    [ "$status" -eq 1 ]
}

@test 'timed-only edit cannot accept an unrelated change to saved UFW settings' {
    local saved
    saved=$(cat "$SAVED")
    profile_controls::snapshot() { printf '{"config":"outside-change"}\n'; }
    run ! access::_edit_rules home '' '{"rules":[]}' "$saved" '{"rules":[{"expires_at":3000}]}'
    [ "$(cat "$SAVED")" = "$saved" ]
}

#!/usr/bin/env bats
# SPDX-License-Identifier: Apache-2.0
# shellcheck disable=SC2030,SC2031,SC2317,SC2329
setup() {
    source "$BATS_TEST_DIRNAME/../src/lib/status.sh"
    source "$BATS_TEST_DIRNAME/../src/notify.sh"
    NOTIFY_LOG="$BATS_TEST_TMPDIR/notifications"
    notify::message() { printf '%s\n' "$1" >>"$NOTIFY_LOG"; }
    notify::open_message() { printf '%s\n' "$1" >>"$NOTIFY_LOG"; }
    CURRENT='{"controls":{"firewall":{"state":"active"}},"network":{"fingerprint":"same"},"usb":{"pending":1,"devices":[{"id":1,"state":"blocked"}]}}'
}

notify_fixture::status_changes() {
    local previous_job=${!:-} notification_job result=0
    notify::status_changes "$@" || result=$?
    notification_job=${!:-}
    # The notifier starts at most one asynchronous approval notification. Wait
    # only for that new child, never for Bats' own per-test timeout watchdog.
    if [[ -n $notification_job && $notification_job != "$previous_job" ]]; then
        wait "$notification_job" || result=$?
    fi
    return "$result"
}

@test 'pending USB is announced when notifier first starts' {
    notify_fixture::status_changes '' "$CURRENT"
    [ "$(cat "$NOTIFY_LOG")" = 'USB approval required' ]
}

@test 'active automatic USB prompts suppress the duplicate approval notification' {
    usb_prompt::enabled() { return 0; }
    timeout() { [[ $* == '3s systemctl --user is-active --quiet octoshield-usb-agent.service' ]]; }
    notify_fixture::status_changes '' "$CURRENT"
    [ ! -e "$NOTIFY_LOG" ]
}

@test 'disabled automatic USB prompts retain notification fallback' {
    usb_prompt::enabled() { return 1; }
    notify_fixture::status_changes '' "$CURRENT"
    [ "$(cat "$NOTIFY_LOG")" = 'USB approval required' ]
}

@test 'stopped USB prompt agent retains notification fallback' {
    usb_prompt::enabled() { return 0; }
    timeout() { return 1; }
    notify_fixture::status_changes '' "$CURRENT"
    [ "$(cat "$NOTIFY_LOG")" = 'USB approval required' ]
}

@test 'unchanged status does not repeat notifications' {
    notify_fixture::status_changes "$CURRENT" "$CURRENT"
    [ ! -e "$NOTIFY_LOG" ]
}

@test 'replacement blocked USB with unchanged count produces a fresh notice' {
    local next
    next=$(jq '.usb.devices[0].id = 2' <<<"$CURRENT")
    notify_fixture::status_changes "$CURRENT" "$next"
    [ "$(cat "$NOTIFY_LOG")" = 'USB approval required' ]
}

@test 'ordinary network changes without affected sharing remain quiet' {
    local next
    next=$(jq '.network.fingerprint = "other"' <<<"$CURRENT")
    notify_fixture::status_changes "$CURRENT" "$next"
    [ ! -e "$NOTIFY_LOG" ]
}

@test 'effective protection change produces a review notice' {
    local next
    next=$(jq '.controls.firewall.state = "partial"' <<<"$CURRENT")
    notify_fixture::status_changes "$CURRENT" "$next"
    [ "$(cat "$NOTIFY_LOG")" = 'Protection status changed' ]
}

@test 'only an unlocked active local session permits approval navigation' {
    XDG_SESSION_ID=c2
    timeout() { printf 'User=%s\nActive=yes\nRemote=no\nLockedHint=no\n' "$UID"; }
    run status::unlocked
    [ "$status" -eq 0 ]
    timeout() { printf 'User=%s\nActive=yes\nRemote=no\nLockedHint=yes\n' "$UID"; }
    run status::unlocked
    [ "$status" -ne 0 ]
    timeout() { printf 'User=%s\nActive=yes\nRemote=yes\nLockedHint=no\n' "$UID"; }
    run status::unlocked
    [ "$status" -ne 0 ]
    timeout() { return 1; }
    run status::unlocked
    [ "$status" -ne 0 ]
}

@test 'another user session is refused even when locally active' {
    XDG_SESSION_ID=c2
    timeout() { printf 'User=%s\nActive=yes\nRemote=no\nLockedHint=no\n' "$((UID + 1))"; }
    run status::unlocked
    [ "$status" -ne 0 ]
}

@test 'settle only distinct observations and direct a changed uplink to the matching permission' {
    local target old changed settled recovered
    target=$(printf %s g1-2-3 | sha256sum)
    target=${target%% *}
    notify::open_message() { printf '%s %s\n' "$3" "$4" >>"$NOTIFY_LOG"; }
    old=$(jq -c --arg t "$target" '.checked_at=1 | .network.shares={($t):"first"}' <<<"$CURRENT")
    changed=$(jq -c --arg t "$target" '.checked_at=2 | .network.fingerprint="changed" | .network.shares[$t]="second"' <<<"$old")
    settled=$(notify::settle "$old" "$changed")
    notify_fixture::status_changes "$old" "$settled"
    [ "$(notify::settle "$settled" "$changed")" = "$settled" ]
    recovered=$(notify::settle "$settled" "$(jq '.checked_at=3' <<<"$old")")
    notify_fixture::status_changes "$settled" "$recovered"
    [ ! -e "$NOTIFY_LOG" ]
    recovered=$(notify::settle "$settled" "$(jq '.checked_at=3' <<<"$changed")")
    notify_fixture::status_changes "$settled" "$recovered"
    notify_fixture::status_changes "$recovered" "$recovered"
    [ "$(cat "$NOTIFY_LOG")" = "firewall $target" ]
}

# Use the real polling path with synthetic reads, including a failed status::read.
notify_fixture::recover() {
    local network=$1 binding=$2 expected=$3 initial gap recovered sample status_previous status_unavailable
    local old_job
    status::read() { [[ -n $sample ]] && printf '%s\n' "$sample"; }
    status::unlocked() { return 0; }
    notify::message() { :; }
    notify::open_message() { printf '%s %s\n' "$3" "${4-}" >>"$NOTIFY_LOG"; }
    initial=$(jq -c '.checked_at=1 | .usb.pending=0 | .network.shares={one:"same"} |
        .exposures.containers.publications={demo:["port/address"]}' <<<"$CURRENT")
    recovered=$(jq -c --arg net "$network" --arg binding "$binding" '.checked_at=3 |
        .network.fingerprint=$net | .network.shares.one=$net |
        .exposures.containers.publications.demo=[$binding]' <<<"$initial")
    for gap in '' '.network={available:false}' '.exposures.containers.publications=null' \
        '.network={available:false} | .exposures.containers.publications=null'; do
        [[ -z $gap ]] || gap=$(jq -c ".checked_at=2 | $gap" <<<"$initial")
        : >"$NOTIFY_LOG"
        status_previous='' status_unavailable=0
        for sample in "$initial" "$gap" "$gap" "$recovered" "$recovered" \
            "$(jq '.checked_at=4' <<<"$recovered")" "$(jq '.checked_at=5' <<<"$recovered")"; do
            old_job=${!:-}
            notify::poll_status
            if [[ -n ${!:-} && ${!:-} != "$old_job" ]]; then wait "$!"; fi
            if [[ $sample == "$recovered" ]]; then
                [[ $(cat "$NOTIFY_LOG") != *firewall* ]]
            fi
        done
        [ "$(cat "$NOTIFY_LOG")" = "$expected" ]
    done
}

@test 'unchanged uplink and publication recover quietly through partial and full outages' {
    notify_fixture::recover same port/address ''
}

@test 'only the changed uplink alerts after two distinct recovered samples' {
    notify_fixture::recover other port/address 'firewall one'
}

@test 'only the broadened publication alerts on recovery' {
    notify_fixture::recover same 'port/*' 'containers demo'
}

@test 'independent uplink and service changes both alert once on recovery' {
    notify_fixture::recover other 'port/*' $'containers demo\nfirewall one'
}

@test 'an unknown first sample has no implied network or service baseline' {
    local first recovered
    first=$(notify::settle '' "$(jq '.checked_at=1 | .network={available:false}' <<<"$CURRENT")")
    recovered=$(notify::settle "$first" "$(jq '.checked_at=2 | .exposures.containers.publications={demo:["port/*"]}' <<<"$CURRENT")")
    notify_fixture::status_changes "$first" "$recovered"
    [ ! -e "$NOTIFY_LOG" ]
}

@test 'one network warning targets every affected grant in stable order' {
    local old changed
    notify::open_message() { printf '%s %s\n' "$3" "$4" >>"$NOTIFY_LOG"; }
    old=$(jq '.network.shares={z:"same",a:"same",b:"other"}' <<<"$CURRENT")
    changed=$(jq '.network={fingerprint:"new",shares:{b:"other",z:"new",a:"new"}}' <<<"$old")
    notify_fixture::status_changes "$old" "$changed"
    [ "$(cat "$NOTIFY_LOG")" = 'firewall a,z' ]
}

@test 'service recreation is quiet, narrowing is quiet and broadening opens one exact target' {
    local old stopped new changed token snapshot publications
    notify::open_message() { printf '%s %s\n' "$3" "$4" >>"$NOTIFY_LOG"; }
    snapshot='{"containers":[{"id":"one","name":"private","project":"sample","service":"traefik","ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"80"},{"HostIp":"::","HostPort":"80"}]}}]}'
    token=$(status::service_token "$(jq .containers[0] <<<"$snapshot")")
    publications=$(status::_publications "$snapshot")
    [[ $publications != *private* && $publications != *sample* && $publications != *traefik* && $publications != *0.0.0.0* ]]
    old=$(jq --argjson pub "$publications" '.checked_at=1 | .exposures.containers.publications=$pub' <<<"$CURRENT")
    stopped=$(notify::settle "$old" "$(jq '.checked_at=2 | .exposures.containers.publications={}' <<<"$old")")
    snapshot=$(jq '.containers[0] |= (.id="two" | .name="replacement" | .ports["80/tcp"]|=reverse)' <<<"$snapshot")
    [ "$(status::_publications "$snapshot")" = "$publications" ]
    # A slow recreation with identical scope is still the same Compose service.
    notify_fixture::status_changes "$stopped" "$(jq '.checked_at=180' <<<"$old")"
    [ ! -e "$NOTIFY_LOG" ]
    notify_fixture::status_changes "$stopped" "$(jq '.checked_at=480' <<<"$old")"
    [ ! -e "$NOTIFY_LOG" ]
    new=$(notify::settle "$stopped" "$(jq '.checked_at=3' <<<"$old")")
    notify_fixture::status_changes "$old" "$stopped"
    notify_fixture::status_changes "$stopped" "$new"
    publications=$(status::_publications "$(jq '.containers[0].ports["80/tcp"]=[{HostIp:"192.0.2.1",HostPort:"80"}]' <<<"$snapshot")")
    changed=$(jq --argjson pub "$publications" '.checked_at=4 | .exposures.containers.publications=$pub' <<<"$new")
    notify_fixture::status_changes "$new" "$changed"
    [ ! -e "$NOTIFY_LOG" ]
    notify_fixture::status_changes "$changed" "$new"
    notify_fixture::status_changes "$new" "$new"
    [ "$(cat "$NOTIFY_LOG")" = "containers $token" ]
    : >"$NOTIFY_LOG"
    stopped=$(notify::settle "$new" "$(jq '.checked_at=200 | .exposures.containers.publications={}' <<<"$new")")
    notify_fixture::status_changes "$stopped" "$(jq '.checked_at=201' <<<"$new")"
    [ ! -s "$NOTIFY_LOG" ]
    notify_fixture::status_changes "$stopped" "$(jq '.checked_at=202 | .exposures.containers.publications={fresh:["new/*"]}' <<<"$new")"
    [ "$(cat "$NOTIFY_LOG")" = 'containers fresh' ]
}

@test 'event monitoring reports a confirmed loss once and resets after recovery' {
    local active partial inactive
    active=$(jq '.usb.pending=0 | .controls.monitor={state:"active"}' <<<"$CURRENT")
    partial=$(jq '.controls.monitor.state="partial"' <<<"$active")
    inactive=$(jq '.controls.monitor.state="inactive"' <<<"$active")
    notify_fixture::status_changes '' "$partial"
    notify_fixture::status_changes "$partial" "$active"
    [ ! -e "$NOTIFY_LOG" ]
    notify_fixture::status_changes "$active" "$partial"
    notify_fixture::status_changes "$partial" "$inactive"
    notify_fixture::status_changes "$inactive" "$inactive"
    [ "$(cat "$NOTIFY_LOG")" = 'Check event monitoring' ]
    notify_fixture::status_changes "$inactive" "$active"
    notify_fixture::status_changes "$active" "$inactive"
    [ "$(wc -l <"$NOTIFY_LOG")" -eq 2 ]
}

@test 'deliberately disabled monitoring is quiet and a failed protection opens the right control' {
    local off failed
    notify::open_message() { printf '%s\n' "$3" >>"$NOTIFY_LOG"; }
    off=$(jq '.controls.monitor={state:"inactive",disabled_by_profile:true}' <<<"$CURRENT")
    notify_fixture::status_changes "$(jq '.controls.monitor={state:"active"}' <<<"$CURRENT")" "$off"
    [ ! -e "$NOTIFY_LOG" ]
    failed=$(jq '.controls.monitor={state:"partial"} | .profiles.results.monitor.status="failed"' <<<"$off")
    notify_fixture::status_changes "$off" "$failed"
    notify_fixture::status_changes "$failed" "$failed"
    [ "$(cat "$NOTIFY_LOG")" = monitor ]
}

@test 'USB counts never duplicate an approval prompt or its fallback' {
    notify::changes 'v1 1-2-3 1 0 0' 'v1 1-2-3 1 1 0'
    [ ! -e "$NOTIFY_LOG" ]
    notify_fixture::status_changes '' "$CURRENT"
    [ "$(cat "$NOTIFY_LOG")" = 'USB approval required' ]
}

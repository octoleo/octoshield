#!/usr/bin/env bats
# SPDX-License-Identifier: Apache-2.0
# shellcheck disable=SC2030,SC2031,SC2317,SC2329
setup() {
    source "$BATS_TEST_DIRNAME/../src/lib/core.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/status.sh"
    STATUS_DIRECTORY="$BATS_TEST_TMPDIR/run"
    STATUS_ETC="$BATS_TEST_TMPDIR/etc"
    STATUS_SYS="$BATS_TEST_TMPDIR/sys"
    STATUS_PROC="$BATS_TEST_TMPDIR/proc"
    mkdir -m 0755 "$STATUS_DIRECTORY"
    mkdir -p "$STATUS_ETC/default" "$STATUS_SYS" "$STATUS_PROC"
    # Production requires root ownership. The fixtures remain usable in CI as an
    # ordinary user; every other permission and size check uses real stat data.
    stat() {
        local value
        value=$(command stat "$@") || return 1
        if [[ $1 == -c && $2 == '%u:%g:%a'* ]]; then value="0:0:${value#*:*:}"; fi
        printf '%s\n' "$value"
    }
    profiles::public_status() {
        printf '%s\n' '{"global":"conference","active":{"firewall":"conference","usb":"office","network":"conference","services":"conference","monitor":"conference"},"overrides":{"usb":"office"},"results":{"firewall":{"status":"applied"},"usb":{"status":"applied"},"network":{"status":"applied"},"services":{"status":"applied"},"monitor":{"status":"applied"}},"catalog":[{"id":"conference","name":"Conference"},{"id":"home","name":"Home"}]}'
    }
    status::control() { status::result active 'Verified test control'; }
    repair::status() { status::result active 'No known retired settings need repair.'; }
    status::secure_boot() { status::result unknown 'Not verified'; }
    status::disk_encryption() { status::result unknown 'Not verified'; }
    status::thunderbolt() { status::result unsupported 'Not available'; }
    status::containers() { status::result unknown 'Not verified'; }
    status::forwarding() { status::result partial 'Forwarding enabled'; }
    status::network_snapshot() { printf '{"connected_count":1,"fingerprint":"%064d"}\n' 0; }
    USB_SNAPSHOT='{"available":true,"status":{"state":"active","summary":"Verified USB policy","profile":"office","pending":0},"devices":[]}'
    usb::profile_snapshot() { printf '%s\n' "$USB_SNAPSHOT"; }
}

@test 'native status probes keep the observer process group without inheriting operation locks' {
    exec 6>"$BATS_TEST_TMPDIR/admission" 8>"$BATS_TEST_TMPDIR/reader" 9>"$BATS_TEST_TMPDIR/writer"
    core::timeout() {
        [[ $1 == --foreground && $2 == --kill-after=1s && $3 == 6s && $4 == env && $5 == LC_ALL=C ]] || return 99
        local descriptor
        for descriptor in 6 8 9; do
            if { : >&"$descriptor"; } 2>/dev/null; then return 98; fi
        done
        printf '%s\n' "${@:6}"
    }
    run status::run systemctl show 'unit with spaces'
    [ "$status" -eq 0 ]
    [ "$output" = $'systemctl\nshow\nunit with spaces' ]
    # Redirections affect only the probe; its observer still owns its locks.
    : >&6
    : >&8
    : >&9
    exec 6>&- 8>&- 9>&-
}

@test 'background status uses the canonical CLI version without a second version constant' {
    unset OCTOSHIELD_VERSION
    run status::version
    [ "$status" -eq 0 ]
    [ "$output" = "$(bash "$BATS_TEST_DIRNAME/../scripts/version.sh")" ]
}

@test 'passive container inspection never activates a stopped Docker service' {
    source "$BATS_TEST_DIRNAME/../src/lib/status.sh"
    status::unit() { printf 'inactive\n'; }
    status::run() {
        printf 'must not connect to Docker\n' >"$BATS_TEST_TMPDIR/activated"
        return 1
    }
    run status::containers
    [ "$status" -eq 0 ]
    [ "$(jq -r .state <<<"$output")" = unknown ]
    [ ! -e "$BATS_TEST_TMPDIR/activated" ]
}

fixture() {
    status::collect >"$STATUS_DIRECTORY/status.json"
    chmod 0644 "$STATUS_DIRECTORY/status.json"
}

@test 'cache carries actual states, profile overrides and unmodified names' {
    fixture
    run status::read
    [ "$status" -eq 0 ]
    jq -e '.schema == 1 and .profiles.available and .profiles.state == "active" and .profiles.active == "conference" and .profiles.overrides.usb == "office" and .profiles.catalog[1].name == "Home" and .exposures.forwarding.state == "partial"' <<<"$output"
}

@test 'a requested destination cannot be active without verified assignments' {
    profiles::public_status() {
        printf '%s\n' '{"global":"conference","active":{},"overrides":{},"results":{},"catalog":[]}'
    }
    fixture
    status::read | jq -e '.profiles.global=="conference" and .profiles.state=="changes_incomplete" and .profiles.active=="unmanaged"'
    run status::text
    [[ $output == *'Changes incomplete for conference'* ]]
}

@test 'repair observations replace the retired sudo control without publishing private fields' {
    repair::status() { printf '%s\n' '{"state":"partial","summary":"A retired setting can be repaired.","private":"PRIVATE RECOVERY DATA"}'; }
    run status::collect
    [ "$status" -eq 0 ]
    jq -e '(.controls | has("sudo") | not) and .recovery.repairs == {state:"partial",summary:"A retired setting can be repaired."}' <<<"$output"
    [[ $output != *'PRIVATE RECOVERY DATA'* ]]
    status::_validate_cache status <<<"$output"
}

@test 'missing or failed repair inspection leaves other observations usable' {
    unset -f repair::status
    run status::collect
    [ "$status" -eq 0 ]
    jq -e '.recovery.repairs.state == "unknown" and .controls.firewall.state == "active"' <<<"$output"
    status::_validate_cache status <<<"$output"
    repair::status() { return 1; }
    run status::collect
    [ "$status" -eq 0 ]
    jq -e '.recovery.repairs.state == "unknown" and .controls.firewall.state == "active"' <<<"$output"
    status::_validate_cache status <<<"$output"
}

@test 'invalid repair output falls back to unknown instead of claiming a completed repair' {
    local repair_fixture
    repair::status() { printf '%s\n' "$repair_fixture"; }
    for repair_fixture in '' 'not json' 'null' '[]' '{"state":"active"}' '{"state":"complete","summary":"Invalid state"}' $'{"state":"active","summary":"First"}\n{"state":"active","summary":"Second"}'; do
        run status::collect
        [ "$status" -eq 0 ]
        jq -e '.recovery.repairs.state == "unknown" and .controls.firewall.state == "active"' <<<"$output"
        status::_validate_cache status <<<"$output"
    done
}

@test 'older status caches remain readable without an optional repair observation' {
    local document
    document=$(status::collect)
    document=$(jq 'del(.recovery) | .controls.sudo = {state:"partial",summary:"Legacy observer output"}' <<<"$document")
    printf '%s\n' "$document" >"$STATUS_DIRECTORY/status.json"
    chmod 0644 "$STATUS_DIRECTORY/status.json"
    run status::read
    [ "$status" -eq 0 ]
    jq -e '(has("recovery") | not) and .controls.firewall.state == "active"' <<<"$output"
    status::_validate_cache status <<<"$(jq '.recovery = {}' <<<"$document")"
}

@test 'optional repair observations are validated when present' {
    local document alteration
    document=$(status::collect)
    for alteration in '.recovery = null' '.recovery = []' '.recovery.repairs = null' '.recovery.repairs = []' '.recovery.repairs.state = "complete"' '.recovery.repairs.summary = 10' '.recovery.repairs.summary = ("x" * 1025)'; do
        run status::_validate_cache status <<<"$(jq "$alteration" <<<"$document")"
        [ "$status" -ne 0 ]
    done
}

@test 'profile projection removes control bytes and private fields' {
    profiles::public_status() {
        printf '%s\n' '{"global":"conference","active":{},"overrides":{},"results":{"firewall":{"status":"failed","message":"secret source"}},"catalog":[{"id":"home","name":"Ho\nme","secret":"SERIAL"}],"private":"SECRET"}'
    }
    run status::profile_snapshot
    [ "$status" -eq 0 ]
    jq -e '.catalog[0].name == "Home" and .results.firewall.status == "failed" and .results.firewall.message == null and .private == null and .catalog[0].secret == null' <<<"$output"
}

@test 'status publishes verified shutdown separately from unavailable and partial results' {
    status::control() {
        printf '%s\n' '{"state":"active","summary":"Verified","disabled_by_profile":true,"private":"not-for-publication"}'
    }
    run status::collect
    [ "$status" -eq 0 ]
    jq -e '.controls.services.disabled_by_profile and (.controls.usb.disabled_by_profile|not) and
        (.controls.network.disabled_by_profile|not)' <<<"$output"
    [[ $output != *not-for-publication* ]]
}

@test 'unfinished operations are separate from live protection evidence' {
    profiles::public_status() {
        printf '%s\n' '{"global":"conference","active":{},"overrides":{},"catalog":[],"results":{"firewall":{"status":"failed","message":"details"},"usb":{"status":"pending","message":"details"}}}'
    }
    run status::collect
    [ "$status" -eq 0 ]
    jq -e '.profiles.state=="changes_incomplete" and .profiles.active!="conference" and .controls.firewall.state == "active" and .controls.usb.state == "active" and .profiles.results.firewall.status=="failed"' <<<"$output"
}
@test 'CLI and sanitized cache distinguish failed, unverified and skipped switch work from overrides' {
    profiles::public_status() {
        printf '%s\n' '{"global":"conference","active":{"firewall":"conference","services":"office"},"overrides":{},"catalog":[],"results":{"firewall":{"status":"applied"}},
            "switch":{"firewall":"verified","usb":"failed","network":"unverified","services":"skipped","monitor":"PRIVATE","private":"skipped"}}'
    }
    fixture
    run status::read
    [ "$status" -eq 0 ]
    jq -e '.profiles.state=="switch_incomplete" and .profiles.active!="conference" and .profiles.switch == {firewall:"verified",usb:"failed",network:"unverified",services:"skipped"} and
        .controls.firewall.state=="active" and .controls.usb.state=="active" and .controls.network.state=="active" and .controls.services.state=="active"' <<<"$output"
    source "$BATS_TEST_DIRNAME/../src/lib/cli.sh"
    run cli::main status
    [ "$status" -eq 0 ]
    [[ $output == *'Switch incomplete'*'conference'*'firewall verified'*'usb failed'*'network unverified'*'services skipped'* ]]
}

@test 'unreadable saved profile state is unknown even when native checks pass' {
    profiles::public_status() { return 1; }
    run status::collect
    [ "$status" -eq 0 ]
    jq -e '.profiles.available == false and .controls.firewall.state == "unknown" and .controls.usb.state == "unknown"' <<<"$output"
}

@test 'public USB inventory includes safe names and allowed devices without private identities' {
    USB_SNAPSHOT=$(jq -c --arg token "$(printf '%064d' 1)" '
        {token:$token,category:"storage",profile:"office",vendor_product:"1234:abcd",port:"1-2",remembered:false} as $base |
        .devices=[$base + {id:2,state:"blocked",name:"Office\u202e USB\n disk",serial:"SECRET",hash:"HASH"},
            $base + {id:3,state:"allowed",name:"Allowed drive",remembered:true},
            $base + {id:4,state:"rejected"}, $base + {id:-5,state:"blocked"},
            $base + {id:6,state:"blocked",token:"invalid"}]' <<<"$USB_SNAPSHOT")
    run status::collect
    [ "$status" -eq 0 ]
    jq -e '.usb.pending == 2 and (.usb.devices | length == 3 and .[0].label == "Office USB disk" and
        .[1].state == "allowed" and .[1].remembered and .[2].label == "USB device" and
        all(.[]; .hash == null and .serial == null))' <<<"$output"
    status::_validate_cache status <<<"$output"
}

@test 'cache validation refuses unsafe USB labels and invalid attachment tokens' {
    local document row
    document=$(status::collect)
    row=$(jq -cn --arg token "$(printf '%064d' 1)" '{id:2,token:$token,state:"blocked",category:"storage",profile:"office",vendor_product:"1234:abcd",port:"1-2",remembered:false,name:"USB disk",label:"USB disk"}')
    document=$(jq -c --argjson row "$row" '.usb.devices = [$row]' <<<"$document")
    status::_validate_cache status <<<"$document"
    run status::_validate_cache status <<<"$(jq '.usb.devices[0].token = "unbound"' <<<"$document")"
    [ "$status" -ne 0 ]
    run status::_validate_cache status <<<"$(jq '.usb.devices[0].label = "USB\u202e disk"' <<<"$document")"
    [ "$status" -ne 0 ]
}

@test 'cache rejects symlink targets and unsafe directories' {
    fixture
    mv "$STATUS_DIRECTORY/status.json" "$STATUS_DIRECTORY/real.json"
    ln -s real.json "$STATUS_DIRECTORY/status.json"
    run status::read
    [ "$status" -ne 0 ]
    rm "$STATUS_DIRECTORY/status.json"
    mv "$STATUS_DIRECTORY/real.json" "$STATUS_DIRECTORY/status.json"
    chmod 0775 "$STATUS_DIRECTORY"
    run status::read
    [ "$status" -ne 0 ]
}

@test 'cache rejects writable, oversized, stale, and malformed documents' {
    fixture
    chmod 0664 "$STATUS_DIRECTORY/status.json"
    run status::read
    [ "$status" -ne 0 ]
    chmod 0644 "$STATUS_DIRECTORY/status.json"
    touch -d '3 minutes ago' "$STATUS_DIRECTORY/status.json"
    run status::read
    [ "$status" -ne 0 ]
    fixture
    head -c 262145 /dev/zero >"$STATUS_DIRECTORY/status.json"
    run status::read
    [ "$status" -ne 0 ]
    printf '{}\n' >"$STATUS_DIRECTORY/status.json"
    run status::read
    [ "$status" -ne 0 ]
}

@test 'fresh mtime cannot make stale observations current' {
    fixture
    local data
    data=$(jq '.checked_at = 1' "$STATUS_DIRECTORY/status.json")
    printf '%s\n' "$data" >"$STATUS_DIRECTORY/status.json"
    run status::read
    [ "$status" -ne 0 ]
}

@test 'future and noninteger observation timestamps are rejected' {
    fixture
    local data
    data=$(jq --argjson now "$(date +%s)" '.checked_at = $now + 3600' "$STATUS_DIRECTORY/status.json")
    printf '%s\n' "$data" >"$STATUS_DIRECTORY/status.json"
    run status::read
    [ "$status" -ne 0 ]
    data=$(jq '.checked_at = 1.5' "$STATUS_DIRECTORY/status.json")
    printf '%s\n' "$data" >"$STATUS_DIRECTORY/status.json"
    run status::read
    [ "$status" -ne 0 ]
}

@test 'reader rejects ownership from an untrusted writer' {
    fixture
    stat() { command stat "$@" | sed 's/^0:0:/1000:1000:/'; }
    run status::read
    [ "$status" -ne 0 ]
}

@test 'collector publishes atomically and preserves cache on failed validation' {
    ((EUID == 0)) || skip 'atomic root-owned publishing is exercised as root in package tests'
    status::refresh full
    local original
    original=$(cat "$STATUS_DIRECTORY/status.json")
    status::collect() { printf '{}\n'; }
    run status::refresh full
    [ "$status" -ne 0 ]
    [ "$(cat "$STATUS_DIRECTORY/status.json")" = "$original" ]
    [ "$(command stat -c %a "$STATUS_DIRECTORY/status.json")" = 644 ]
}

@test 'AppArmor loaded profiles retain honest partial coverage' {
    source "$BATS_TEST_DIRNAME/../src/lib/status.sh"
    STATUS_SYS="$BATS_TEST_TMPDIR/sys"
    mkdir -p "$STATUS_SYS/module/apparmor/parameters"
    printf Y >"$STATUS_SYS/module/apparmor/parameters/enabled"
    aa-status() { :; }
    status::run() { printf '{"profiles":{"one":"enforce","two":"complain"}}\n'; }
    run status::apparmor
    [ "$status" -eq 0 ]
    jq -e '.state == "partial"' <<<"$output"
}

@test 'verified root encryption is positive without claiming whole disk coverage' {
    source "$BATS_TEST_DIRNAME/../src/lib/status.sh"
    status::run() {
        case "$1" in
            findmnt) printf '/dev/mapper/root\n' ;;
            lsblk) printf '%s\n' '{"blockdevices":[{"name":"root","type":"lvm","children":[{"name":"luks","type":"crypt","children":[{"name":"disk","type":"disk"}]}]}]}' ;;
            *) return 1 ;;
        esac
    }
    run status::disk_encryption
    [ "$status" -eq 0 ]
    jq -e '.state == "active" and (.summary | contains("not a whole-disk certification")) and .source == null' <<<"$output"
}

@test 'missing Thunderbolt DMA evidence never reports full protection' {
    source "$BATS_TEST_DIRNAME/../src/lib/status.sh"
    STATUS_SYS="$BATS_TEST_TMPDIR/sys"
    mkdir -p "$STATUS_SYS/bus/thunderbolt/devices/domain0"
    printf 'user\n' >"$STATUS_SYS/bus/thunderbolt/devices/domain0/security"
    run status::thunderbolt
    [ "$status" -eq 0 ]
    jq -e '.state == "partial"' <<<"$output"
    printf '1\n' >"$STATUS_SYS/bus/thunderbolt/devices/domain0/iommu_dma_protection"
    run status::thunderbolt
    [ "$status" -eq 0 ]
    jq -e '.state == "active"' <<<"$output"
}

@test 'firewall needs actual IPv6 chain evidence as well as enabled configuration' {
    source "$BATS_TEST_DIRNAME/../src/lib/status.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/profiles.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/profile_firewall_verify.sh"
    STATUS_ETC="$BATS_TEST_TMPDIR/etc"
    printf 'IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\nDEFAULT_FORWARD_POLICY="DROP"\n' >"$STATUS_ETC/default/ufw"
    ufw() { :; }
    status::run() {
        [[ $1 != ufw ]] || printf 'Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n'
        return 0
    }
    run status::firewall
    [ "$status" -eq 0 ]
    jq -e '.state == "partial"' <<<"$output"
    status::run() {
        local prefix=ufw
        case "$1" in
            ufw) printf 'Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n' ;;
            iptables-save | ip6tables-save)
                [[ $1 == iptables-save ]] || prefix=ufw6
                printf '*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n:%s-user-input - [0:0]\n' "$prefix"
                printf '%s\n' "-A INPUT -j $prefix-before-input" "-A $prefix-before-input -j $prefix-user-input" COMMIT
                ;;
            *) return 1 ;;
        esac
    }
    run status::firewall
    [ "$status" -eq 0 ]
    jq -e '.state == "active"' <<<"$output"
    sed -i 's/DEFAULT_FORWARD_POLICY="DROP"/DEFAULT_FORWARD_POLICY="ACCEPT"/' "$STATUS_ETC/default/ufw"
    run status::firewall
    [ "$status" -eq 0 ]
    jq -e '.state == "partial"' <<<"$output"
}

@test 'active monitor needs a recent valid heartbeat' {
    source "$BATS_TEST_DIRNAME/../src/lib/status.sh"
    STATUS_DIRECTORY="$BATS_TEST_TMPDIR/run"
    status::unit() { printf 'active\n'; }
    run status::monitor
    [ "$status" -eq 0 ]
    jq -e '.state == "partial"' <<<"$output"
    printf 'v1 1-2-3 0 0 0\n' >"$STATUS_DIRECTORY/events"
    chmod 0644 "$STATUS_DIRECTORY/events"
    run status::monitor
    [ "$status" -eq 0 ]
    jq -e '.state == "active"' <<<"$output"
    touch -d '2 minutes ago' "$STATUS_DIRECTORY/events"
    run status::monitor
    [ "$status" -eq 0 ]
    jq -e '.state == "partial" and (.summary | contains("stale"))' <<<"$output"
}

@test 'disabled APT periodic processing does not count as active updates' {
    source "$BATS_TEST_DIRNAME/../src/lib/status.sh"
    status::unit() { printf 'active\n'; }
    status::run() { printf '%s\n' 'APT::Periodic::Enable "0";' 'APT::Periodic::Unattended-Upgrade "1";' 'APT::Periodic::Update-Package-Lists "1";'; }
    run status::updates
    [ "$status" -eq 0 ]
    jq -e '.state == "partial"' <<<"$output"
}

@test 'Wi-Fi connection changes alter only the public fingerprint even with unchanged carrier' {
    source "$BATS_TEST_DIRNAME/../src/lib/status.sh"
    STATUS_SYS="$BATS_TEST_TMPDIR/sys"
    mkdir -p "$STATUS_SYS/class/net/wlan0/device"
    printf '1\n' >"$STATUS_SYS/class/net/wlan0/carrier"
    nmcli() { :; }
    status::run() { if [[ $1 == nmcli ]]; then printf 'private-connection-one:wifi:wlan0\n'; else printf '[]\n'; fi; }
    local first second
    first=$(status::network_snapshot)
    status::run() { if [[ $1 == nmcli ]]; then printf 'private-connection-two:wifi:wlan0\n'; else printf '[]\n'; fi; }
    second=$(status::network_snapshot)
    [ "$(jq -r .fingerprint <<<"$first")" != "$(jq -r .fingerprint <<<"$second")" ]
    [ "$(jq -r .connected_count <<<"$second")" = 1 ]
    [[ $first != *private* && $second != *private* ]]
}

@test 'actual USB legacy approval scope is retained independently of global profile assignment' {
    USB_SNAPSHOT=$(jq '.status.profile="legacy"' <<<"$USB_SNAPSHOT")
    run status::collect
    [ "$status" -eq 0 ]
    jq -e '.usb.profile == "legacy" and .profiles.assignments.usb == "office"' <<<"$output"
}

usb_fixture() {
    USB_SNAPSHOT=$(jq -cn --arg token "$(printf '%064d' 1)" '
        {available:true,status:{state:"active",summary:"Verified USB policy",profile:"office",pending:1},
         devices:[{id:7,token:$token,state:"blocked",category:"storage",profile:"office",vendor_product:"1234:abcd",port:"1-2",remembered:false,name:"USB disk"}]}')
    status::collect_usb >"$STATUS_DIRECTORY/usb.json"
    chmod 0644 "$STATUS_DIRECTORY/usb.json"
}

@test 'fast USB cache is readable independently of the full inspection' {
    usb_fixture
    [ ! -e "$STATUS_DIRECTORY/status.json" ]
    run status::read_usb
    [ "$status" -eq 0 ]
    jq -e '.schema == 1 and .usb.available and .usb.state == "active" and .usb.profile == "office" and .usb.pending == 1 and .usb.devices[0].name == "USB disk"' <<<"$output"
}

@test 'standalone readers accept only their own cache format without a USB adapter' {
    fixture
    usb_fixture
    unset -f usb::profile_snapshot
    status::read >/dev/null
    status::read_usb >/dev/null
    mv "$STATUS_DIRECTORY/status.json" "$STATUS_DIRECTORY/full.json"
    mv "$STATUS_DIRECTORY/usb.json" "$STATUS_DIRECTORY/status.json"
    mv "$STATUS_DIRECTORY/full.json" "$STATUS_DIRECTORY/usb.json"
    run status::read
    [ "$status" -ne 0 ]
    run status::read_usb
    [ "$status" -ne 0 ]
}

@test 'each collector binds USB status and device rows to one verified observation' {
    usb_fixture
    usb::profile_snapshot() {
        printf 'snapshot\n' >>"$BATS_TEST_TMPDIR/snapshot-calls"
        printf '%s\n' "$USB_SNAPSHOT"
    }
    usb::devices_json() { touch "$BATS_TEST_TMPDIR/duplicate"; }
    run status::collect_usb
    [ "$status" -eq 0 ]
    status::_validate_cache usb <<<"$output"
    jq -e '.usb.available and .usb.state == "active" and .usb.pending == 1' <<<"$output"
    [ "$(cat "$BATS_TEST_TMPDIR/snapshot-calls")" = snapshot ]
    run status::collect
    [ "$status" -eq 0 ]
    status::_validate_cache status <<<"$output"
    jq -e '.controls.usb.state == "active" and .usb.profile == "office" and .usb.pending == 1 and .usb.devices[0].name == "USB disk"' <<<"$output"
    [ "$(cat "$BATS_TEST_TMPDIR/snapshot-calls")" = $'snapshot\nsnapshot' ]
    [ ! -e "$BATS_TEST_TMPDIR/duplicate" ]
}

@test 'missing or failed USB snapshots never trigger a second, unverified inventory' {
    usb::devices_json() { touch "$BATS_TEST_TMPDIR/duplicate"; }
    usb::profile_snapshot() { return 1; }
    local source
    for source in failed missing; do
        if [[ $source == missing ]]; then unset -f usb::profile_snapshot; fi
        run status::collect_usb
        [ "$status" -eq 0 ]
        status::_validate_cache usb <<<"$output"
        jq -e '(.usb.available | not) and .usb.state == "unknown" and .usb.devices == []' <<<"$output"
        run status::collect
        [ "$status" -eq 0 ]
        status::_validate_cache status <<<"$output"
        jq -e '(.usb.available | not) and .controls.usb.state == "unknown" and .usb.devices == []' <<<"$output"
    done
    [ ! -e "$BATS_TEST_TMPDIR/duplicate" ]
}

@test 'fast USB refresh never advances or replaces the full inspection' {
    usb_fixture
    fixture
    local original
    original=$(cat "$STATUS_DIRECTORY/status.json")
    # Collector tests also run unprivileged in CI; only ownership-changing
    # system calls are mocked, while paths and atomic replacement remain real.
    chown() { :; }
    if ((EUID == 0)); then status::refresh_usb; else
        run status::refresh_usb
        [ "$status" -ne 0 ]
    fi
    [ "$(cat "$STATUS_DIRECTORY/status.json")" = "$original" ]
}

@test 'fast USB cache distinguishes unavailable data from no devices' {
    usb_fixture
    USB_SNAPSHOT=$(jq '.available=false' <<<"$USB_SNAPSHOT")
    run status::collect_usb
    [ "$status" -eq 0 ]
    status::_validate_cache usb <<<"$output"
    jq -e '.usb.available == false and .usb.state == "unknown" and .usb.pending == null and (.usb.devices | length == 0)' <<<"$output"
    USB_SNAPSHOT=$(jq '.available=true | .devices=[]' <<<"$USB_SNAPSHOT")
    run status::collect_usb
    [ "$status" -eq 0 ]
    jq -e '.usb.available and .usb.state == "active" and .usb.pending == 0 and (.usb.devices | length == 0)' <<<"$output"
}

@test 'inactive and unmanaged USB never expose actionable fast inventory' {
    usb_fixture
    USB_SNAPSHOT=$(jq '.status.state="inactive"' <<<"$USB_SNAPSHOT")
    run status::collect_usb
    [ "$status" -eq 0 ]
    jq -e '.usb.available == false and .usb.state == "unknown" and (.usb.devices | length == 0)' <<<"$output"
    USB_SNAPSHOT=$(jq '.status.state="unknown"' <<<"$USB_SNAPSHOT")
    run status::collect_usb
    [ "$status" -eq 0 ]
    jq -e '.usb.available == false and (.usb.devices | length == 0)' <<<"$output"
}

@test 'fast USB collection refuses invalid and mixed-profile inventories' {
    usb_fixture
    USB_SNAPSHOT=$(jq '.devices=[{id:7,state:"blocked"}]' <<<"$USB_SNAPSHOT")
    run status::collect_usb
    [ "$status" -eq 0 ]
    jq -e '.usb.available == false' <<<"$output"
    usb_fixture
    USB_SNAPSHOT=$(jq '.status.profile="conference"' <<<"$USB_SNAPSHOT")
    run status::collect_usb
    [ "$status" -eq 0 ]
    jq -e '.usb.available == false and .usb.profile == "conference"' <<<"$output"
}

@test 'fast USB reader enforces its own short observation lifetime' {
    usb_fixture
    local document
    document=$(jq --argjson checked "$(($(date +%s) - 11))" '.checked_at = $checked' "$STATUS_DIRECTORY/usb.json")
    printf '%s\n' "$document" >"$STATUS_DIRECTORY/usb.json"
    run status::read_usb
    [ "$status" -ne 0 ]
    usb_fixture
    touch -d '20 seconds ago' "$STATUS_DIRECTORY/usb.json"
    run status::read_usb
    [ "$status" -ne 0 ]
}

@test 'fast USB reader refuses symlinks, writable files and malformed documents' {
    usb_fixture
    chmod 0664 "$STATUS_DIRECTORY/usb.json"
    run status::read_usb
    [ "$status" -ne 0 ]
    chmod 0644 "$STATUS_DIRECTORY/usb.json"
    mv "$STATUS_DIRECTORY/usb.json" "$STATUS_DIRECTORY/real-usb.json"
    ln -s real-usb.json "$STATUS_DIRECTORY/usb.json"
    run status::read_usb
    [ "$status" -ne 0 ]
    rm "$STATUS_DIRECTORY/usb.json"
    printf '{"schema":1}\n' >"$STATUS_DIRECTORY/usb.json"
    chmod 0644 "$STATUS_DIRECTORY/usb.json"
    run status::read_usb
    [ "$status" -ne 0 ]
}

@test 'fast USB validator refuses duplicate attachments and dishonest pending counts' {
    usb_fixture
    local document
    document=$(cat "$STATUS_DIRECTORY/usb.json")
    run status::_validate_cache usb <<<"$(jq '.usb.devices += .usb.devices | .usb.pending = 2' <<<"$document")"
    [ "$status" -ne 0 ]
    run status::_validate_cache usb <<<"$(jq '.usb.pending = 0' <<<"$document")"
    [ "$status" -ne 0 ]
    run status::_validate_cache usb <<<"$(jq '.usb.available = false' <<<"$document")"
    [ "$status" -ne 0 ]
}

@test 'unavailable inventory preserves the USB setup action and has no pending count' {
    usb::profile_snapshot() {
        printf '%s\n' '{"status":{"state":"unknown","summary":"Resume enrollment","profile":"legacy","action":"resume","pending":null},"available":false,"devices":[]}'
    }
    run status::collect_usb
    [ "$status" -eq 0 ]
    status::_validate_cache usb <<<"$output"
    jq -e '.usb.action == "resume" and .usb.pending == null and (.usb.available | not)' <<<"$output"
    run status::collect
    [ "$status" -eq 0 ]
    status::_validate_cache status <<<"$output"
    jq -e '.usb.pending == null and .controls.usb.pending == null and (.usb.available | not)' <<<"$output"
}

@test 'uplink fingerprints ignore OctoJoom bridge churn, sort VPNs and notice a default route change' {
    source "$BATS_TEST_DIRNAME/../src/lib/status.sh"
    STATUS_SYS="$BATS_TEST_TMPDIR/sys"
    local gateway=192.0.2.1 devices="$STATUS_SYS/class/net" first second index
    mkdir -p "$devices/enp3s0/device" "$devices/wlan0/device"
    printf '1\n' | tee "$devices/enp3s0/carrier" >"$devices/wlan0/carrier"
    local connections=$'wifi-uuid:wifi:wlan0\nethernet-uuid:802-3-ethernet:enp3s0\nprivate-vpn:vpn:tun0'
    nmcli() { :; }
    status::run() {
        case "$1 $2 $3" in
            nmcli*) printf '%s\n' "$connections" ;;
            'ip -j -4') printf '[{"dst":"default","gateway":"%s","dev":"enp3s0","metric":50}]\n' "$gateway" ;;
            'ip -j -6') printf '[]\n' ;;
            *) return 1 ;;
        esac
    }
    first=$(status::network_snapshot)
    for index in 1 2 3; do
        mkdir -p "$devices/br-$index" "$devices/veth$index"
        printf '1\n' | tee "$devices/br-$index/carrier" >"$devices/veth$index/carrier"
        connections="bridge-uuid:bridge:br-$index"$'\n'"$(tac <<<"$connections")"
        second=$(status::network_snapshot)
        [ "$first" = "$second" ]
        rm -r "$devices/br-$index" "$devices/veth$index"
        connections=$(tail -n +2 <<<"$connections")
        [ "$first" = "$(status::network_snapshot)" ]
    done
    [[ $first != *uuid* && $first != *vpn* && $first != *wlan0* && $first != *192.0* ]]
    gateway=198.51.100.1
    [ "$first" != "$(status::network_snapshot)" ]
    gateway=192.0.2.1
    connections=${connections/private-vpn/new-vpn}
    [ "$first" != "$(status::network_snapshot)" ]
}

@test 'a failed route read is unknown and retains no network identifiers' {
    source "$BATS_TEST_DIRNAME/../src/lib/status.sh"
    STATUS_SYS="$BATS_TEST_TMPDIR/sys"
    nmcli() { :; }
    status::run() { [[ $1 == nmcli ]] || return 1; }
    run status::network_snapshot
    [ "$status" -eq 0 ]
    jq -e '.available==false and .fingerprint==null and .connected_count==null' <<<"$output"
}

@test 'heartbeat reports only counters and observation time even when the active profile has drifted' {
    source "$BATS_TEST_DIRNAME/../src/lib/status.sh"
    STATUS_DIRECTORY="$BATS_TEST_TMPDIR/run"
    profile_controls::verify() { status::result partial 'Settings differ'; }
    status::unit() { printf 'active\n'; }
    printf 'v1 12-22-33 7 8 9\n' >"$STATUS_DIRECTORY/events"
    chmod 0644 "$STATUS_DIRECTORY/events"
    local checked
    checked=$(stat -c %Y "$STATUS_DIRECTORY/events")
    run status::control monitor office
    [ "$status" -eq 0 ]
    jq -e --argjson t "$checked" '.profile=="office" and .state=="partial" and .monitoring=={running:true,checked_at:$t,firewall:"7",usb:"8",auth:"9"}' <<<"$output"
    [[ $output != *12-22-33* ]]
    touch -d '120 seconds ago' "$STATUS_DIRECTORY/events"
    run status::monitor
    jq -e '.monitoring=={running:true} and .state=="partial"' <<<"$output"
    status::unit() { printf 'inactive\n'; }
    run status::control monitor office
    jq -e '.monitoring=={running:false} and .state=="partial"' <<<"$output"
}

@test 'each grant on a changed interface gets one opaque digest regardless of port count' {
    source "$BATS_TEST_DIRNAME/../src/lib/status.sh"
    local token before after connection=private-wifi
    status::_uplinks() {
        printf 'wlan0 carrier\nwlan0 active wifi %s\nenp3s0 carrier\n' "$connection"
    }
    profile_controls::_read() {
        printf '%s\n' '{"policy":{"rules":[{"group":"g1-2-3","id":"r1-2-4","interface":"wlan0","expires_at":0},{"group":"g1-2-3","id":"r1-2-7","interface":"wlan0","expires_at":0},{"id":"r2-3-4","interface":"wlan0","expires_at":0},{"id":"r1-2-5","interface":"enp3s0","expires_at":0},{"id":"r1-2-6","interface":"any","expires_at":1}]}}'
    }
    token=$(printf %s g1-2-3 | sha256sum)
    before=$(status::network_snapshot)
    connection=replacement
    after=$(status::network_snapshot)
    [[ $before != *wlan0* && $before != *private-wifi* && $before != *g1-2-3* ]]
    jq -e --arg key "${token%% *}" --arg other "$(status::_digest r2-3-4)" --argjson old "$before" '
      (.shares|length)==3 and .shares[$key]!=$old.shares[$key] and .shares[$other]==.shares[$key] and
      (.shares|del(.[$key],.[$other]))==($old.shares|del(.[$key],.[$other]))' <<<"$after"
}

@test 'one scoped edit and a background cycle reuse fresh inventory without retiming unrelated evidence' {
    local calls="$BATS_TEST_TMPDIR/inspections" old current
    status::collect_usb >"$STATUS_DIRECTORY/usb.json"
    fixture
    old=$(date -d '10 seconds ago' +%s)
    jq --argjson old "$old" '.checked_at=$old|.system_checked_at=$old' "$STATUS_DIRECTORY/status.json" >"$STATUS_DIRECTORY/temp"
    mv "$STATUS_DIRECTORY/temp" "$STATUS_DIRECTORY/status.json"
    status::control() {
        echo "$1" >>"$calls"
        status::result active "Verified $1"
    }
    usb::profile_snapshot() {
        echo usb >>"$calls"
        printf '%s\n' "$USB_SNAPSHOT"
    }
    status::disk_encryption() {
        echo disk >>"$calls"
        status::result unknown 'Test'
    }
    repair::status() {
        echo repair >>"$calls"
        status::result unknown 'Test'
    }
    current=$(status::collect network)
    [ "$(cat "$calls")" = network ]
    jq -e --argjson old "$old" '.checked_at==$old and .controls.network.summary=="Verified network"' <<<"$current"
    : >"$calls"
    current=$(status::collect cycle)
    grep -qx firewall "$calls"
    run grep -Ex 'usb|disk|repair' "$calls"
    [ "$status" -eq 1 ]
    jq -e --argjson old "$old" '.system_checked_at==$old and .usb.checked_at>=$old' <<<"$current"
}

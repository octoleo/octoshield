#!/usr/bin/env bats
# SPDX-License-Identifier: Apache-2.0
# All privileged operations are mocks. Files are confined to BATS_TEST_TMPDIR.
# ShellCheck cannot follow functions installed as mocks by Bats setup.
# shellcheck disable=SC2317,SC2329

setup() {
    bats_require_minimum_version 1.5.0
    # shellcheck source=src/lib/usb.sh
    source "$BATS_TEST_DIRNAME/../src/lib/usb.sh"
    USB_CONFIG_DIR="$BATS_TEST_TMPDIR/etc/usbguard"
    USB_STATE_DIR="$BATS_TEST_TMPDIR/state"
    USB_LOG_DIR="$BATS_TEST_TMPDIR/log"
    USB_UNIT_DIR="$BATS_TEST_TMPDIR/units"
    USB_PROC_DIR="$BATS_TEST_TMPDIR/proc"
    mkdir -p "$USB_PROC_DIR/sys/kernel/random"
    printf '11111111-2222-3333-4444-555555555555\n' >"$USB_PROC_DIR/sys/kernel/random/boot_id"
    TEST_CALLS="$BATS_TEST_TMPDIR/calls"
    TEST_POLICY='allow id 1234:abcd serial "trusted" name "Keyboard" hash "abcd" via-port "1-1" with-interface 03:01:01'
    TEST_DEVICE="7: $TEST_POLICY"
    mkdir -p "$USB_UNIT_DIR"
    : >"$TEST_CALLS"
    core::log() { printf '%s\n' "$*"; }
    core::die() {
        printf '%s\n' "$*" >&2
        return 1
    }
    core::require_root() { return 0; }
    core::confirm() {
        printf 'confirm\n' >>"$TEST_CALLS"
        [[ ${TEST_DECLINE:-no} != yes ]]
    }
    core::record() { printf 'record %s\n' "$*" >>"$TEST_CALLS"; }
    core::backup() { printf 'backup %s\n' "$*" >>"$TEST_CALLS"; }
    core::write_file() {
        [[ ${TEST_WRITE_FAIL:-} != "$1" ]] || return 1
        mkdir -p "${1%/*}"
        cat >"$1"
        chmod "$2" "$1"
    }
    core::install_packages() {
        printf 'packages %s\n' "$*" >>"$TEST_CALLS"
        usb::_masked_by_us usbguard.service || return 1
        usb::_masked_by_us usbguard-dbus.service || return 1
        [[ ${TEST_APT_FAIL:-no} != yes ]]
    }
    usb::_unmanaged() { [[ ${TEST_UNMANAGED:-no} == yes ]]; }
    install() {
        local -a args=()
        while (($#)); do
            case "$1" in
                -o | -g) shift 2 ;;
                *)
                    args+=("$1")
                    shift
                    ;;
            esac
        done
        command install "${args[@]}"
    }
    systemctl() {
        printf 'systemctl %s\n' "$*" >>"$TEST_CALLS"
        case "$1" in
            show) printf '%s\n' "${TEST_INVOCATION:-0123456789abcdef0123456789abcdef}" ;;
            mask) ln -s /dev/null "$USB_UNIT_DIR/$2" ;;
            unmask) rm "$USB_UNIT_DIR/$2" ;;
            is-enabled) return 1 ;;
            is-active) [[ ${TEST_ACTIVE:-yes} == yes ]] ;;
            enable) [[ ${TEST_START_FAIL:-no} != yes ]] ;;
            *) return 1 ;;
        esac
    }
    usbguard() {
        printf 'usbguard %s\n' "$*" >>"$TEST_CALLS"
        case "$1" in
            generate-policy)
                [[ ${TEST_GENERATE_FAIL:-no} != yes ]] || return 1
                if [[ ${TEST_POLICY_CHANGE:-no} == yes && -f "$BATS_TEST_TMPDIR/generated" ]]; then
                    printf '%s changed\n' "$TEST_POLICY"
                else
                    printf '%s\n' "${TEST_GENERATED:-$TEST_POLICY}"
                fi
                touch "$BATS_TEST_TMPDIR/generated"
                ;;
            list-devices) printf '%s\n' "$TEST_DEVICE" ;;
            list-rules) cat "$USB_CONFIG_DIR/rules.conf" ;;
            get-parameter)
                case "$2" in ImplicitPolicyTarget) printf 'block\n' ;; InsertedDevicePolicy) printf 'apply-policy\n' ;; esac
                ;;
            append-rule) printf '%s\n' "$2" >>"$USB_CONFIG_DIR/rules.conf" ;;
            allow-device | block-device)
                [[ ${TEST_DEVICE_FAIL:-no} != yes ]] || return 1
                TEST_DEVICE="$2: ${1%-device} ${TEST_DEVICE#* * }"
                ;;
            *) return 1 ;;
        esac
    }
}

@test "fresh enrollment masks services before installation and keeps only bridge masked" {
    run usb::apply
    [ "$status" -eq 0 ]
    [ -f "$USB_STATE_DIR/enrolled" ]
    [ ! -e "$USB_STATE_DIR/pending" ]
    [ ! -L "$USB_UNIT_DIR/usbguard.service" ]
    [ -L "$USB_UNIT_DIR/usbguard-dbus.service" ]
    [ "$(cat "$USB_CONFIG_DIR/rules.conf")" = "$TEST_POLICY" ]
    [ "$(stat -c %a "$USB_CONFIG_DIR/rules.conf")" = 600 ]
    [ "$(stat -c %a "$USB_LOG_DIR")" = 700 ]
    grep -Fx 'IPCAllowedUsers=root' "$USB_CONFIG_DIR/usbguard-daemon.conf"
    grep -Fx 'AuthorizedDefault=none' "$USB_CONFIG_DIR/usbguard-daemon.conf"
    run ! grep -Eq '^(IPCAllowedGroups|IPCAccessControlFiles)=' "$USB_CONFIG_DIR/usbguard-daemon.conf"
}

@test "repeat setup preserves trusted rules and never enrolls newly present devices" {
    usb::apply
    : >"$TEST_CALLS"
    local TEST_GENERATED='allow id ffff:ffff name "untrusted" hash "new" via-port "2-1"'
    run usb::apply
    [ "$status" -eq 0 ]
    run ! grep -q generate-policy "$TEST_CALLS"
    run ! grep -q untrusted "$USB_CONFIG_DIR/rules.conf"
}

@test "existing unmanaged deployment is left unchanged" {
    TEST_UNMANAGED=yes
    run usb::apply
    [ "$status" -ne 0 ]
    [[ $output == *'existing USBGuard installation'* ]]
    [ ! -d "$USB_STATE_DIR" ]
    [ ! -s "$TEST_CALLS" ]
}

@test "declining initial enrollment makes no system changes" {
    TEST_DECLINE=yes
    run usb::apply
    [ "$status" -ne 0 ]
    [ ! -d "$USB_STATE_DIR" ]
    run ! grep -q 'systemctl\|packages' "$TEST_CALLS"
}

@test "apt failure leaves persistent mask and resumable state" {
    TEST_APT_FAIL=yes
    run usb::apply
    [ "$status" -ne 0 ]
    [ -f "$USB_STATE_DIR/pending" ]
    [ -L "$USB_UNIT_DIR/usbguard.service" ]
    [ ! -f "$USB_STATE_DIR/enrolled" ]
    TEST_APT_FAIL=no
    run usb::apply
    [ "$status" -eq 0 ]
}

@test "preexisting service mask is not removed or adopted" {
    ln -s /dev/null "$USB_UNIT_DIR/usbguard.service"
    run usb::apply
    [ "$status" -ne 0 ]
    [ -L "$USB_UNIT_DIR/usbguard.service" ]
    [ ! -f "$USB_STATE_DIR/masked-usbguard.service" ]
    run ! grep -q '^packages' "$TEST_CALLS"
}

@test "changing USB topology during review aborts without enrollment" {
    TEST_POLICY_CHANGE=yes
    run usb::apply
    [ "$status" -ne 0 ]
    [[ $output == *'device set changed'* ]]
    [ ! -f "$USB_STATE_DIR/enrolled" ]
    [ -L "$USB_UNIT_DIR/usbguard.service" ]
    run ! grep -q 'systemctl enable' "$TEST_CALLS"
}

@test "policy generator failure cannot enable service" {
    TEST_GENERATE_FAIL=yes
    run usb::apply
    [ "$status" -ne 0 ]
    run ! grep -q 'systemctl enable' "$TEST_CALLS"
}

@test "empty or broad generated policy is refused" {
    local policy
    for policy in '' 'allow' 'allow id *:*'; do
        run usb::_valid_policy <<<"$policy"
        [ "$status" -ne 0 ]
    done
}

@test "config write failure propagates and cannot enable service" {
    TEST_WRITE_FAIL="$USB_CONFIG_DIR/usbguard-daemon.conf"
    run usb::apply
    [ "$status" -ne 0 ]
    [ ! -f "$USB_STATE_DIR/enrolled" ]
    run ! grep -q 'systemctl enable' "$TEST_CALLS"
}

@test "failed startup retains reviewed enrollment for safe retry" {
    TEST_START_FAIL=yes
    run usb::apply
    [ "$status" -ne 0 ]
    [ -f "$USB_STATE_DIR/enrolled" ]
    : >"$TEST_CALLS"
    TEST_START_FAIL=no
    run usb::apply
    [ "$status" -eq 0 ]
    run ! grep -q generate-policy "$TEST_CALLS"
    [ ! -e "$USB_STATE_DIR/pending" ]
}

@test "changed managed configuration is never silently replaced" {
    usb::apply
    printf 'ImplicitPolicyTarget=allow\n' >>"$USB_CONFIG_DIR/usbguard-daemon.conf"
    : >"$TEST_CALLS"
    run usb::apply
    [ "$status" -ne 0 ]
    [[ $output == *'missing or changed'* ]]
    run ! grep -q 'systemctl enable' "$TEST_CALLS"
}

@test "device selectors accept only bounded positive numeric IDs" {
    for id in '' 0 -1 007 4294967295 10000000000 'allow id *:*' '--permanent' '1;touch /tmp/no' '1+2'; do
        run usb::allow "$id"
        [ "$status" -ne 0 ]
    done
    run ! grep -q 'usbguard allow-device' "$TEST_CALLS"
}

@test "allow is temporary by default and requires physical review" {
    run usb::allow 7
    [ "$status" -eq 0 ]
    grep -Fx 'usbguard allow-device 7' "$TEST_CALLS"
    grep -Fx confirm "$TEST_CALLS"
    run ! grep -q '^backup' "$TEST_CALLS"
}

@test "permanent authorization explicitly requested and backed up" {
    usb::apply
    : >"$TEST_CALLS"
    run usb::allow 7 --permanent
    [ "$status" -eq 0 ]
    grep -Fx 'usbguard allow-device 7' "$TEST_CALLS"
    grep -Fx 'usbguard append-rule allow id 1234:abcd hash "abcd" via-port "1-1"' "$TEST_CALLS"
    grep -Fx "backup $USB_CONFIG_DIR/rules.conf" "$TEST_CALLS"
    [ "$(cat "$USB_STATE_DIR/active-profile")" = legacy ]
    grep -Fx 'allow id 1234:abcd hash "abcd" via-port "1-1"' "$USB_STATE_DIR/legacy.rules"
}

@test "unrecognized allow options and extra block arguments are refused" {
    run usb::allow 7 --all
    [ "$status" -ne 0 ]
    run usb::block 7 --permanent
    [ "$status" -ne 0 ]
    [ ! -s "$TEST_CALLS" ]
}

@test "missing or changed device cannot be authorized" {
    run usb::allow 8
    [ "$status" -ne 0 ]
    run ! grep -q 'usbguard allow-device' "$TEST_CALLS"
    core::confirm() { TEST_DEVICE='7: allow id ffff:ffff name "changed"'; }
    run usb::allow 7
    [ "$status" -ne 0 ]
    [[ $output == *'identity/state changed'* ]]
    run ! grep -q 'usbguard allow-device' "$TEST_CALLS"
}

@test "authorization cancellation and backend failure propagate" {
    TEST_DECLINE=yes
    run usb::allow 7
    [ "$status" -ne 0 ]
    run ! grep -q 'usbguard allow-device' "$TEST_CALLS"
    TEST_DECLINE=no
    TEST_DEVICE_FAIL=yes
    run usb::allow 7
    [ "$status" -ne 0 ]
    run ! grep -q '^record' "$TEST_CALLS"
}

@test "blocking is confirmed and temporary" {
    # The synthetic keyboard supplies no storage. Mounted and swap devices
    # have dedicated inventories and safety checks in usb-profiles.bats.
    lsblk() { printf '%s\n' '{"blockdevices":[]}'; }
    run usb::block 7
    [ "$status" -eq 0 ]
    grep -Fx 'usbguard block-device 7' "$TEST_CALLS"
    grep -Fx confirm "$TEST_CALLS"
}

@test "no device modification occurs without administrator privileges" {
    core::require_root() { return 1; }
    run usb::allow 7
    [ "$status" -ne 0 ]
    run usb::apply
    [ "$status" -ne 0 ]
    [ ! -s "$TEST_CALLS" ]
}

@test "device listing renders terminal control characters harmless" {
    TEST_DEVICE=$'7: allow name "\e[31mspoof"'
    run usb::list
    [ "$status" -eq 0 ]
    [[ $output != *$'\e'* ]]
    [[ $output == *'\\033[31m'* || $output == *'\033[31m'* ]]
}

@test "inactive daemon refuses device approval and reports incomplete setup" {
    TEST_ACTIVE=no
    mkdir -p "$USB_STATE_DIR"
    touch "$USB_STATE_DIR/pending"
    run usb::allow 7
    [ "$status" -ne 0 ]
    run ! grep -q 'usbguard allow-device' "$TEST_CALLS"
    usb::profile_snapshot | jq -e '.status.state == "unknown" and .status.action == "resume" and (.available | not)'
}

@test "USB enrollment steps distinguish new interrupted and independently managed policies" {
    usb::profile_snapshot | jq -e '.status.action == "setup" and .status.pending == null'
    TEST_UNMANAGED=yes
    usb::profile_snapshot | jq -e '.status.action == "review"'
    mkdir -p "$USB_STATE_DIR"
    touch "$USB_STATE_DIR/pending"
    usb::profile_snapshot | jq -e '.status.action == "resume"'
}

@test "initial enrollment reviews each device and cancellation preserves the safe mask" {
    local TEST_GENERATED="$TEST_POLICY"$'\nallow id 2222:eeee name "Camera" hash "camera" via-port "1-2"'
    core::confirm() {
        printf '%s\n' "$*" >>"$TEST_CALLS"
        [[ $* != *'port 1-2?'* ]]
    }
    run usb::apply
    [ "$status" -eq 3 ]
    grep -q 'port 1-1?' "$TEST_CALLS"
    grep -q 'port 1-2?' "$TEST_CALLS"
    [ ! -f "$USB_STATE_DIR/enrolled" ]
    [ -L "$USB_UNIT_DIR/usbguard.service" ]
}

@test "setup cannot claim success if an enrolled keyboard stays blocked" {
    TEST_DEVICE="7: block ${TEST_POLICY#allow }"
    run usb::apply
    [ "$status" -eq 5 ]
    [[ $output == *'authorizations could not be verified'* ]]
    [ -f "$USB_STATE_DIR/enrolled" ]
    run ! grep -q '^record USBGuard enabled' "$TEST_CALLS"
}

@test "declining startup retains the saved USB policy without enabling service" {
    usb::apply
    : >"$TEST_CALLS"
    TEST_ACTIVE=no TEST_DECLINE=yes
    run usb::apply
    [ "$status" -eq 3 ]
    [ "$(cat "$USB_CONFIG_DIR/rules.conf")" = "$TEST_POLICY" ]
    run ! grep -q 'systemctl enable' "$TEST_CALLS"
}

@test "a recycled numeric ID after daemon restart cannot inherit terminal consent" {
    core::confirm() { TEST_INVOCATION=abcdef0123456789abcdef0123456789; }
    run usb::allow 7
    [ "$status" -ne 0 ]
    run ! grep -q 'allow-device' "$TEST_CALLS"
}

@test "first profile setup asks once per allowed attachment, separately from enabling USBGuard" {
    TEST_DEVICE="7: $TEST_POLICY"$'\n8: block id 5678:abcd hash "blocked" via-port "1-2"'
    core::confirm() { printf 'decision %s %s\n' "${CORE_PROMPT:-review}" "$1" >>"$TEST_CALLS"; }
    usb::profile_preflight office
    [ "$(grep -c '^decision ' "$TEST_CALLS")" -eq 4 ]
    [ "$(grep -c '^decision usb_include .*profile office' "$TEST_CALLS")" -eq 1 ]
    grep -q '^decision review .*Enable USBGuard.*office' "$TEST_CALLS"
    grep -q '^decision review .*Remember this exact set .*profile office' "$TEST_CALLS"
    [ "$USB_PROFILE_PREVIEW_POLICY" = "$(usb::_canonical "$TEST_POLICY")" ]
    [ ! -f "$USB_STATE_DIR/profiles/office.rules" ]
    [ "$(usb::active_profile)" = legacy ]
}

@test "recognition and activation alone never grant named membership" {
    core::confirm() { [[ ${CORE_PROMPT:-} != usb_include ]]; }
    run usb::profile_preflight office
    [ "$status" -eq 3 ]
    [ -f "$USB_STATE_DIR/enrolled" ]
    [ "$(cat "$USB_CONFIG_DIR/rules.conf")" = "$TEST_POLICY" ]
    [ ! -f "$USB_STATE_DIR/profiles/office.rules" ]
    [ "$(usb::active_profile)" = legacy ]
}

@test "refusing initial activation keeps installation masked and skips membership" {
    core::confirm() { [[ $1 == 'USB enrollment:'* ]]; }
    run usb::profile_preflight office
    [ "$status" -eq 3 ]
    [ ! -e "$USB_STATE_DIR/enrolled" ]
    [ -L "$USB_UNIT_DIR/usbguard.service" ]
    run ! grep -q 'systemctl enable\|usbguard list-devices' "$TEST_CALLS"
}

#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Keep file types, modes and link counts real in unprivileged Bats fixtures.
# shellcheck disable=SC2317,SC2329

fixture::unprivileged_install() {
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
}

fixture::root_metadata() {
    stat() {
        local value
        value=$(command stat "$@") || return 1
        case "${2-}" in
            '%u:%a' | '%u:%a:%h:%s') value="0:${value#*:}" ;;
            '%u:%g:%a:%F') value="0:0:${value#*:*:}" ;;
        esac
        printf '%s\n' "$value"
    }
}

fixture::release_media() {
    local page theme
    printf '%s' 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jh4kAAAAASUVORK5CYII=' |
        base64 --decode >"$BATS_TEST_TMPDIR/pixel.png"
    for page in overview protections usb office privacy diagnostics monitoring recovery; do
        for theme in light dark; do
            cp "$BATS_TEST_TMPDIR/pixel.png" "$FIXTURE/build/screenshots/OctoShield-$page-$theme.png"
        done
    done
    for theme in light dark; do
        cp "$BATS_TEST_TMPDIR/pixel.png" "$FIXTURE/data/branding/OctoShield-$theme.png"
    done
}

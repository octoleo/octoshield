#!/usr/bin/env bats
# SPDX-License-Identifier: Apache-2.0
# Bats invokes command mocks through the production dispatch table.
# shellcheck disable=SC2317,SC2329

setup() {
    source "$BATS_TEST_DIRNAME/../src/lib/core.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/api.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/usb.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/office.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/profiles.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/access.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/connections.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/diagnostics.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/containers.sh"
    source "$BATS_TEST_DIRNAME/../src/lib/cli.sh"
    core::require_local() { :; }
    core::supported_os() { :; }
    cli::system() {
        printf 'SYSTEM'
        printf ' <%s>' "$@"
        printf '\n'
    }
}

@test 'help exposes the full command set' {
    run cli::main --help
    [ "$status" -eq 0 ]
    [[ $output == *'usb allow ID'* && $output == *'monitor status'* && $output == *'office'* ]]
}

@test 'setup uses the shared menu and never forwards arbitrary controls' {
    export OCTOSHIELD_ROOT=/usr/lib/octoshield
    profile_cli::choice() { printf '%s\n' "$selection"; }
    local selection=network
    run cli::setup </dev/null
    [[ $output == *'SYSTEM <apply> <network>'* ]]
    selection=repair
    run cli::setup </dev/null
    [[ $output == *'SYSTEM <repair>'* ]]
    selection='firewall;id'
    run cli::setup </dev/null
    [[ $output == *'Unknown choice.'* && $output != *SYSTEM* ]]
}

@test 'administrator CLI refuses changes when safe GNU supervision is unavailable' {
    ((EUID == 0)) || skip 'the administrator branch requires root'
    # setup substitutes cli::system for parser tests; a fresh interpreter keeps
    # this prerequisite test on the real administrator dispatch path.
    run bash -c '
        source "$1/core.sh"
        source "$1/cli.sh"
        source "$1/api.sh"
        fixture=$2
        core::require_local() { :; }
        core::supported_os() { :; }
        core::timeout_program() { return 1; }
        core::begin() { : >"$fixture/unexpected-transaction"; }
        api::dispatch() { : >"$fixture/unexpected-dispatch"; }
        cli::system apply firewall
    ' _ "$BATS_TEST_DIRNAME/../src/lib" "$BATS_TEST_TMPDIR"
    [ "$status" -ne 0 ]
    [ ! -e "$BATS_TEST_TMPDIR/unexpected-transaction" ]
    [ ! -e "$BATS_TEST_TMPDIR/unexpected-dispatch" ]
}

@test 'profile commands pass exact validated arguments through the shared boundary' {
    run cli::main profile apply office usb
    [ "$status" -eq 0 ]
    [ "$output" = 'SYSTEM <profile> <apply> <office> <usb>' ]
    run cli::main profile rule-add conference 443 tcp 192.0.2.0/24 wlan0 30
    [ "$status" -eq 0 ]
    [ "$output" = 'SYSTEM <profile> <rule-add> <conference> <443> <tcp> <192.0.2.0/24> <wlan0> <30>' ]
    run cli::main profile apply '../../etc' usb
    [ "$status" -eq 2 ]
    [[ $output != *SYSTEM* ]]
    run cli::main profile set office services.printing enabled
    [ "$status" -eq 0 ]
}

@test 'status JSON never escalates and preserves unavailable status failure' {
    status::read() { printf '{"schema":1}\n'; }
    run cli::main status --json
    [ "$status" -eq 0 ]
    [ "$output" = '{"schema":1}' ]
    status::read() { return 8; }
    run cli::main status --json
    [ "$status" -eq 8 ]
}

@test 'update discovery remains a user action without privileged dispatch' {
    updates::show() { printf 'updates checked\n'; }
    run cli::main updates check
    [ "$status" -eq 0 ]
    [ "$output" = 'updates checked' ]
    run cli::main updates install
    [ "$status" -eq 2 ]
}

@test 'profile USB enrollment and forgetting retain bounded arguments' {
    run cli::main usb enroll office
    [ "$status" -eq 0 ]
    [ "$output" = 'SYSTEM <usb> <enroll> <office>' ]
    run cli::main usb forget 7
    [ "$status" -eq 0 ]
    [ "$output" = 'SYSTEM <usb> <forget> <7>' ]
    run cli::main usb enroll '../escape'
    [ "$status" -eq 2 ]
}

@test 'unknown commands and extra arguments are rejected' {
    run cli::main shell 'touch /tmp/bad'
    [ "$status" -eq 2 ]
    run cli::main status extra
    [ "$status" -eq 2 ]
    run cli::main apply
    [ "$status" -eq 2 ]
}

@test 'only registered controls reach privilege boundary' {
    run cli::main apply firewall
    [ "$status" -eq 0 ]
    [ "$output" = 'SYSTEM <apply> <firewall>' ]
    run cli::main apply 'firewall;id'
    [ "$status" -eq 2 ]
    [[ $output != *SYSTEM* ]]
}

@test 'system repair has one fixed privilege request and retired sudo activation is unavailable' {
    run cli::main repair
    [ "$status" -eq 0 ]
    [ "$output" = 'SYSTEM <repair>' ]
    run cli::main repair /etc/sudoers
    [ "$status" -eq 2 ]
    [[ $output != *SYSTEM* ]]
    run cli::main apply sudo
    [ "$status" -eq 2 ]
    [[ $output != *SYSTEM* ]]
}

@test 'USB approval accepts numeric ID and explicit permanent flag' {
    run cli::main usb allow 17 --permanent
    [ "$status" -eq 0 ]
    [ "$output" = 'SYSTEM <usb> <allow> <17> <--permanent>' ]
    run cli::main usb allow --all
    [ "$status" -eq 2 ]
    run cli::main usb allow 17 --all
    [ "$status" -eq 2 ]
    run cli::main usb block '1;id'
    [ "$status" -eq 2 ]
}

@test 'USB list never accepts a rule or extra argument' {
    run cli::main usb list allow
    [ "$status" -eq 2 ]
}

@test 'monitor status dispatches to read only service inspection' {
    monitor::status() { printf status-ok; }
    run cli::main monitor status
    [ "$status" -eq 0 ]
    [ "$output" = status-ok ]
    run cli::main monitor arbitrary
    [ "$status" -eq 2 ]
}

@test 'desktop restore dispatch preserves normal user session' {
    desktop::restore() { printf restore-ok; }
    run cli::main desktop restore
    [ "$status" -eq 0 ]
    [ "$output" = restore-ok ]
}

@test 'office CIDR parser rejects broad or malformed input' {
    run office::valid_subnet 192.168.10.0/24
    [ "$status" -eq 0 ]
    run office::valid_subnet 0.0.0.0/0
    [ "$status" -ne 0 ]
    run office::valid_subnet 192.168.999.0/24
    [ "$status" -ne 0 ]
    run office::valid_subnet '192.168.1.0/24;id'
    [ "$status" -ne 0 ]
    run office::valid_subnet 192.168.1.0/33
    [ "$status" -ne 0 ]
}

@test 'office service menu dispatches one transaction after selection' {
    run cli::office_system <<<'3
cups.service'
    [ "$status" -eq 0 ]
    [[ $output == *'SYSTEM <office> <service> <cups.service>' ]]
}

@test 'guided access commands validate and preserve grouped permission arguments' {
    run cli::main access allow home 80,443 tcp 192.0.2.0/24 enp3s0 60
    [ "$status" -eq 0 ]
    [ "$output" = 'SYSTEM <access> <allow> <home> <80,443> <tcp> <192.0.2.0/24> <enp3s0> <60>' ]
    run cli::main access update home g123-4-5 443 tcp 2001:db8::/64 enp3s0 30
    [ "$status" -eq 0 ]
    run cli::main access allow home '80;id' tcp any any 60
    [ "$status" -eq 2 ]
    [[ $output != *SYSTEM* ]]
    run cli::main access revoke home '../rule'
    [ "$status" -eq 2 ]
}

@test 'firewall recovery commands use fixed validated system arguments' {
    run cli::main access recover office
    [ "$status" -eq 0 ]
    [ "$output" = 'SYSTEM <access> <recover> <office>' ]
    run cli::main access reconcile office
    [ "$status" -eq 0 ]
    [ "$output" = 'SYSTEM <access> <reconcile> <office>' ]
    run cli::main access restore
    [ "$status" -eq 0 ]
    [ "$output" = 'SYSTEM <access> <restore>' ]
    for command in recover reconcile; do
        run cli::main access "$command" '../office'
        [ "$status" -eq 2 ]
        run cli::main access "$command" office extra
        [ "$status" -eq 2 ]
    done
    run cli::main access restore firewall
    [ "$status" -eq 2 ]
}

@test 'a blocked access menu offers recovery before asking for permission details' {
    cli::system() {
        if [[ $1 == access && $2 == list ]]; then
            printf '%s\n' '{"profile":"office","ready":false,"summary":"Recovery required","recovery":{"observed":{"summary":"Native rules are readable"},"message":"Previous application failed"},"rules":[]}'
        else
            printf 'SYSTEM'
            printf ' <%s>' "$@"
            printf '\n'
        fi
    }
    run cli::access_menu <<<'1'
    [ "$status" -ne 0 ]
    [[ $output != *'Who may connect?'* && $output != *'SYSTEM <access> <allow>'* ]]
    run cli::access_menu <<<'5'
    [ "$status" -eq 0 ]
    [[ $output == *'SYSTEM <access> <recover> <office>'* ]]
    run cli::access_menu <<<'6'
    [ "$status" -eq 0 ]
    [[ $output == *'SYSTEM <access> <restore>'* ]]
    run cli::access_menu <<<'7'
    [ "$status" -eq 0 ]
    [[ $output == *'SYSTEM <access> <reconcile> <office>'* ]]
}

@test 'connection and diagnostic commands share the bounded system route' {
    local uuid=12345678-abcd-1234-5678-123456789abc
    run cli::main connections set "$uuid" discovery false
    [ "$status" -eq 0 ]
    [ "$output" = "SYSTEM <connections> <set> <$uuid> <discovery> <false>" ]
    run cli::main connections set "$uuid" password secret
    [ "$status" -eq 2 ]
    run cli::main diagnostics show disk_encryption
    [ "$status" -eq 0 ]
    [ "$output" = 'SYSTEM <diagnostics> <show> <disk_encryption>' ]
    run cli::main diagnostics show /etc/shadow
    [ "$status" -eq 2 ]
}

@test 'web access menu selects effective profile and detected LAN without copied IDs' {
    cli::system() {
        case "$1 $2" in
            'access list') printf '%s\n' '{"kind":"access","profile":"office","ready":true,"summary":"Current permissions","rules":[],"networks":[{"name":"Office cable","uuid":"12345678-abcd-1234-5678-123456789abc","active":true,"lan_candidate":true,"interface":"enp3s0","subnets":["192.0.2.0/24"]},{"name":"Docker","active":true,"lan_candidate":false,"interface":"docker0","subnets":["172.17.0.0/16"]}]}' ;;
            *)
                printf 'SYSTEM'
                printf ' <%s>' "$@"
                printf '\n'
                ;;
        esac
    }
    run cli::access_menu <<<$'1\n1\n1\n1\n30\n'
    [ "$status" -eq 0 ]
    [[ $output == *'SYSTEM <access> <allow> <office> <80,443> <tcp> <192.0.2.0/24> <enp3s0@12345678-abcd-1234-5678-123456789abc> <30+disconnect>' ]]
    [[ $output == *'delay cleanup'* && $output == *'[Y/n]'* ]]
    [[ $output != *'Docker · docker0'* ]]
    run cli::access_menu <<<$'1\n1\n1\n1\n30\nn'
    [ "$status" -eq 0 ]
    [[ $output == *'<30>' && $output != *'+disconnect>'* ]]
    run cli::access_menu <<<$'1\n1\n1\n1\n0'
    [ "$status" -eq 0 ]
    [[ $output == *'<0>' && $output != *'Stop sharing when'* ]]
    run cli::access_menu <<<$'1\n1\n1\n1\n30\ninvalid'
    [ "$status" -eq 2 ]
    [[ $output != *'SYSTEM <access> <allow>'* ]]
    run cli::access_menu <<<$'1\n1\n4'
    [ "$status" -eq 2 ]
    [[ $output != *'This connection only'* && $output != *'SYSTEM <access> <allow>'* ]]
    run access::validate allow office 80,443 tcp 192.0.2.0/24 enp3s0 connection
    [ "$status" -ne 0 ]
}

@test 'permission selection revokes grouped rule without identifier entry' {
    cli::system() {
        if [[ $1 == access && $2 == list ]]; then
            printf '%s\n' '{"profile":"home","ready":true,"summary":"Verified","rules":[{"id":"g123-4-5","label":"Web","state":"active","source":"192.0.2.0/24","interface":"enp3s0"}]}'
        else
            printf 'SYSTEM'
            printf ' <%s>' "$@"
            printf '\n'
        fi
    }
    run cli::access_menu <<<'3
1'
    [ "$status" -eq 0 ]
    [[ $output == *'SYSTEM <access> <revoke> <home> <g123-4-5>' ]]
}

@test 'revoke menu uses verified live choices independently of pending edits' {
    cli::system() {
        if [[ $1 == access && $2 == list ]]; then
            printf '%s\n' '{"profile":"home","ready":false,"summary":"Draft pending","rules":[
              {"id":"g9-4-5","label":"SSH","state":"pending","source":"any","interface":"any"},
              {"id":"g123-4-5","label":"Web","state":"active","source":"192.0.2.0/24","interface":"enp3s0"}]}'
        else
            printf 'SYSTEM %s\n' "$*"
        fi
    }
    run cli::access_menu <<<'3
1'
    [ "$status" -eq 0 ]
    [[ $output == *'SYSTEM access revoke home g123-4-5' ]]
}

@test 'cancelling access menu never dispatches a mutation' {
    cli::system() {
        [[ $1 == access && $2 == list ]] || {
            printf 'unexpected mutation'
            return 99
        }
        printf '%s\n' '{"profile":"home","summary":"Verified","rules":[]}'
    }
    run cli::access_menu <<<''
    [ "$status" -eq 0 ]
    [[ $output != *'unexpected mutation'* ]]
}

@test 'container commands never use the privileged dispatcher' {
    local id
    printf -v id '%064d' 1
    containers::dispatch() {
        printf 'USER'
        printf ' <%s>' "$@"
        printf '\n'
    }
    run cli::main containers plan "$id"
    [ "$status" -eq 0 ]
    [ "$output" = "USER <plan> <$id>" ]
    run cli::main containers localize "$id" bad-token
    [ "$status" -eq 2 ]
    [[ $output != *SYSTEM* && $output != *USER* ]]
}

@test 'guided diagnostics reaches findings after the first page and stops on request' {
    cli::system() {
        case "$*" in
            'diagnostics show containers 0') printf '%s\n' '{"title":"Services","summary":"Page one","findings":[],"next_offset":20}' ;;
            'diagnostics show containers 20') printf '%s\n' '{"title":"Services","summary":"Page two","findings":[{"title":"Last service","state":"active","detail":"Local","source":"","action":""}]}' ;;
            *) return 2 ;;
        esac
    }
    run cli::diagnostics_menu <<<$'2\ny'
    [ "$status" -eq 0 ]
    [[ $output == *'Last service'* ]]
    run cli::diagnostics_menu <<<$'2\nn'
    [ "$status" -eq 0 ]
    [[ $output != *'Last service'* ]]
}

@test 'guided reads can capture JSON on a local terminal without relaxing mutation or SSH checks' {
    # Run an installed-style launcher with no native actions or real authentication.
    cat >"$BATS_TEST_TMPDIR/check" <<'SCRIPT'
set -eu
source "$BATS_TEST_DIRNAME/../src/lib/core.sh"
source "$BATS_TEST_DIRNAME/../src/lib/cli.sh"
core::supported_os() { :; }
cli::installed_command() { printf '/bin/true'; }
sudo() { [[ $1 == -- && $2 == /bin/true ]] && printf 'inventory'; }
api::validate() { :; }
api::mutates() { return 1; }
api::dispatch() { printf 'inventory'; }
result=$(cli::system profile list)
[[ $result == inventory ]]
if result=$(cli::system apply firewall); then exit 10; fi
if result=$(SSH_CONNECTION=remote cli::system profile list); then exit 11; fi
printf 'local checks passed\n'
SCRIPT
    export BATS_TEST_DIRNAME
    cd "$BATS_TEST_TMPDIR" || return 1
    if command -v script >/dev/null; then
        run script -q -e -c 'bash ./check' /dev/null
    elif command -v python3 >/dev/null; then
        run python3 -c 'import os, pty, sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(["bash", "./check"])))'
    else skip 'a pseudo-terminal requires script or python3'; fi
    [ "$status" -eq 0 ]
    [[ $output == *'local checks passed'* ]]
}

@test 'USB review carries the selected attachment and profile, and Enter keeps a blocked device blocked' {
    local identity
    identity=$(printf '%064d' 5)
    cli::system() {
        if [[ $1 == usb && $2 == devices ]]; then
            printf '[{"id":41,"token":"%s","label":"Hub","port":"1-2","functions":"Hub and storage","state":"blocked","profile":"travel"}]\n' "$identity"
        else printf 'SYSTEM %s\n' "$*"; fi
    }
    run cli::main usb <<<$'1\n1\n2'
    [ "$status" -eq 0 ]
    [[ $output == *'Hub and storage'* && $output == *"SYSTEM usb approve 41 $identity travel profile"* ]]
    run cli::main usb <<<$'1\n1\n'
    [ "$status" -eq 0 ]
    [[ $output != *'SYSTEM usb'* ]]
    run cli::main usb <<<$'2\n1'
    [ "$status" -ne 0 ]
}

@test 'USB terminal commands only accept validated scoped decisions, including forgotten unplugged devices' {
    local identity
    identity=$(printf '%064d' 5)
    run cli::main usb approve 41 "$identity" office once
    [ "$status" -eq 0 ]
    run cli::main usb revoke 41 "$identity" office block
    [ "$status" -eq 0 ]
    run cli::main usb approve 41 fake office profile
    [ "$status" -eq 2 ]
    run cli::main usb approve 41 "$identity" office all
    [ "$status" -eq 2 ]
    cli::system() {
        if [[ $1 == usb && $2 == saved ]]; then
            printf '{"profile":"travel","saved":[{"label":"Dock","port":"1-2","functions":"Hub","token":"%s","connected":false}]}\n' "$identity"
        else printf 'SYSTEM %s\n' "$*"; fi
    }
    run cli::main usb <<<$'2\n1'
    [ "$status" -eq 0 ]
    [[ $output == *'unplugged'* && $output == *"SYSTEM usb forget-saved $identity travel"* ]]
}

@test 'the connection menu offers review without correction for matching settings' {
    cli::system() {
        printf '%s\n' '{"profile":"office","connections":[{"name":"Lab","uuid":"id","type":"ethernet","token":"fixture",
            "autoconnect":"yes","llmnr":"0","mdns":"0","runtime":{"summary":"Offline"}}],
          "findings":[{"uuid":"id","field":"autoconnect","recorded":"Off","expected":"On","saved":"On"}]}'
    }
    run cli::connections_menu <<<$'1\n1\nq'
    [ "$status" -eq 0 ]
    [[ $output == *'now matches profile'* && $output != *'expected On, saved On'* && $output != *'restore the profile preference'* ]]
}

@test 'connection menu selects offline drift first and commits one focused review, without reconnecting' {
    local identity saved_uuid=12345678-abcd-1234-5678-123456789abc
    identity=$(printf '%064d' 3)
    cli::system() {
        if [[ $1 == connections && $2 == list ]]; then
            printf '{"profile":"office","connections":[{"name":"Cable","type":"ethernet","active":true,"interface":"enp1s0","uuid":"other"},
              {"name":"Workshop","review":true,"type":"wifi","active_known":true,"active":false,"uuid":"%s","token":"%s","autoconnect":"yes","mdns":"2","llmnr":"0","mac":"permanent","runtime":{"summary":"Offline"}}],
              "findings":[{"uuid":"%s","field":"autoconnect","expected":"Off","saved":"On"}]}\n' "$saved_uuid" "$identity" "$saved_uuid"
        else printf 'SYSTEM %s\n' "$*"; fi
    }
    run cli::connections_menu <<<$'1\n1\n2\n\n1'
    [ "$status" -eq 0 ]
    [[ $output == *'expected Off, saved On'* && $output == *"SYSTEM connections save $saved_uuid $identity false keep stable"* ]]
    [[ $output != *'SYSTEM connections reconnect'* ]]
    run cli::connections_menu <<<$'1\n1\nr\n\nk'
    [ "$status" -eq 0 ]
    [[ $output == *"SYSTEM connections save $saved_uuid $identity restore keep accept"* ]]
    run cli::connections_menu <<<$'1\n1\n1\nq'
    [ "$status" -eq 0 ]
    [[ $output != *SYSTEM* ]]
    run cli::connections_menu <<<$'1\n2'
    [ "$status" -eq 0 ]
    [[ $output == *"SYSTEM connections connect $saved_uuid $identity"* ]]
}

@test 'profile manager copies only preferences by default and reviews assigned changes together' {
    source "$BATS_TEST_DIRNAME/../src/lib/profile_cli.sh"
    usb::_profile_policy() { :; }
    cli::system() {
        case "$1 $2" in
            'profile list') profiles::_defaults | jq '[.profiles.office+{id:"office"}]' ;;
            'profile show') profiles::_show "$(profiles::_defaults)" office | jq '.assigned=["monitor"]' ;;
            *) printf 'SYSTEM %s\n' "$*" ;;
        esac
    }
    profile_cli::input() { printf 'travel\n'; }
    profile_cli::choice() { printf '%s\n' "$2"; }
    run profile_cli::create <<<'1'
    [ "$status" -eq 0 ]
    [[ $output == *'SYSTEM profile create travel office preferences'* ]]
    profile_cli::choice() { IFS= read -r selection && printf '%s\n' "$selection"; }
    run profile_cli::setting office <<<$'2\nenabled\n8\nfalse\nsave'
    [ "$status" -eq 0 ]
    [[ $output == *'SYSTEM profile save office true,false,baseline,baseline,disabled,disabled,disabled,disabled,true true,false,enabled,baseline,disabled,disabled,disabled,disabled,false'* ]]
    run profile_cli::setting office <<<$'8\nfalse\ndiscard'
    [ "$status" -eq 0 ]
    [[ $output != *SYSTEM* ]]
}

@test 'each profile menu choice changes only its named field through the shared save path' {
    source "$BATS_TEST_DIRNAME/../src/lib/profile_cli.sh"
    usb::_profile_policy() { :; }
    local document edited index field value
    document=$(profiles::_defaults)
    cli::system() {
        case "$1 $2" in
            'profile show') profiles::_show "$document" "$3" ;;
            'profile save') profiles::validate "${@:2}" && profiles::_edited "$document" "${@:3}" ;;
            *) return 1 ;;
        esac
    }
    profile_cli::choice() { IFS= read -r selection && printf '%s\n' "$selection"; }
    for index in "${!PROFILE_SETTINGS[@]}"; do
        field=${PROFILE_SETTINGS[index]}
        case "$field" in
            services.*) value=enabled ;;
            network.discovery) value=true ;;
            *) value=false ;;
        esac
        edited=$(profile_cli::setting office <<<"$index"$'\n'"$value"$'\nsave')
        jq -e --arg key "$field" --arg value "$value" --argjson original "$document" '
            ($key|split(".")) as $path | .profiles.office as $result |
            ($result|getpath($path)|tostring)==$value and
            ($result|delpaths([$path]))==($original.profiles.office|delpaths([$path]))' <<<"$edited"
    done
    run profile_cli::setting office <<<$'2\ntrue\nsave'
    [ "$status" -eq 2 ]
    run profile_cli::setting office <<<$'9\nfalse\nsave'
    [ "$status" -eq 2 ]
}

@test 'private activity menu selects by outcome and keeps exact validated record IDs' {
    run cli::main backups --json
    [ "$status" -eq 0 ]
    run cli::main backups --json extra
    [ "$status" -eq 2 ]
    cli::system() {
        if [[ $1 == backups && $2 == --json ]]; then
            printf '%s\n' '{"incomplete":true,"records":[{"id":"20261224T112233Z-10","action":"profile apply office","outcome":"Partial"}]}'
        else printf 'SYSTEM %s\n' "$*"; fi
    }
    run cli::backup_menu <<<'1'
    [ "$status" -eq 0 ]
    [[ $output == *'profile apply office · Partial'* && $output == *'SYSTEM backup-show 20261224T112233Z-10'* ]]
}

@test 'guided edit shows the previous deadline, keeps it and reuses the selected source only explicitly' {
    cli::system() {
        if [[ $1 == access && $2 == list ]]; then
            printf '{"profile":"office","ready":true,"summary":"Verified","rules":[{"id":"g123-4-5","label":"Web","state":"active","source":"192.0.2.0/24","interface":"enp3s0","ports":"80,443","protocol":"tcp","expires_at":1893456000,"stop_on_disconnect":%s}],"networks":[{"name":"Lab","uuid":"12345678-abcd-1234-5678-123456789abc","active":true,"lan_candidate":true,"interface":"enp3s0","subnets":["192.0.2.0/24"]}]}\n' "$guarded"
        else printf 'SYSTEM %s\n' "$*"; fi
    }
    local guarded=true
    run cli::access_menu <<<$'2\n1\n1\n2\n192.0.2.0/24\nenp3s0\n'
    [ "$status" -eq 0 ]
    [[ $output == *'2030-01-01T00:00:00Z'* && $output == *'SYSTEM access update office g123-4-5 80,443 tcp 192.0.2.0/24 enp3s0 keep'* ]]
    [[ $output == *'Stop on disconnect'* && $output == *'Keep expiry retains disconnect cleanup'* ]]
    run cli::access_menu <<<$'2\n1\n1\n1\n1\n60\n'
    [ "$status" -eq 0 ]
    [[ $output == *'SYSTEM access update office g123-4-5 '*" 60+disconnect" ]]
    guarded=false
    run cli::access_menu <<<$'2\n1\n1\n1\n1\n60\n'
    [ "$status" -eq 0 ]
    [[ $output == *'SYSTEM access update office g123-4-5 '*" 60" ]]
    run cli::access_menu <<<$'1\n1\n2\nany\nany\n0'
    [ "$status" -eq 2 ]
    [[ $output != *SYSTEM* ]]
}

@test 'connection menu follows a continuation and restores the exact offline field' {
    local id=12345678-abcd-1234-5678-123456789abc identity
    identity=$(printf '%064d' 5)
    cli::system() {
        case "$*" in
            'connections list')
                printf '{"profile":"office","connections":[],"next_cursor":"%s"}\n' "$id"
                ;;
            "connections list $id")
                printf '{"profile":"office","cursor":"%s","connections":[{"name":"Workshop","review":true,"uuid":"%s","token":"%s","type":"ethernet","active":false,"active_known":true,"runtime":{"summary":"Offline"}}],
                    "findings":[{"uuid":"%s","field":"discovery","expected":"Off","saved":"On"}]}\n' "$id" "$id" "$identity" "$id"
                ;;
            *) printf 'SYSTEM %s\n' "$*" ;;
        esac
    }
    run cli::connections_menu <<<$'1\n1\n1\n\nr'
    [ "$status" -eq 0 ]
    [[ $output == *"SYSTEM connections save $id $identity keep restore keep"* ]]
}

@test 'a reviewed shared mismatch offers the assigned network profile without selecting a saved network' {
    cli::system() {
        if [[ $1 == connections && $2 == list ]]; then
            printf '%s\n' '{"profile":"office","connections":[],"findings":[{"uuid":"","field":"shared","mismatch":true,"external":false,"expected":"Profile defaults","saved":"Different"}]}'
        else printf 'SYSTEM %s\n' "$*"; fi
    }
    run cli::connections_menu <<<1
    [ "$status" -eq 0 ]
    [[ $output == *'SYSTEM profile apply office network'* && $output != *'connections reconcile'* ]]
}

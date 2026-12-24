# Testing

## CLI and shared backend

Install test/build dependencies on Ubuntu:

```bash
sudo apt-get update
sudo apt-get install build-essential bats shellcheck shfmt jq apt-utils gnupg appstream python3
# Ubuntu 26.04 additionally requires its side-by-side GNU utilities package.
if [ "$(. /etc/os-release; printf '%s' "$VERSION_ID")" = 26.04 ]; then
    sudo apt-get install gnu-coreutils
fi
make check
```

Run ordinary tests from the repository root without root privileges. Temporary fixtures and command mocks must never harden the development host, install security packages, change its firewall, or alter real USB authorization. The separate package lifecycle test described below deliberately installs/removes the application only inside a disposable CI container.

| Target | Purpose |
| --- | --- |
| `make check` | CLI/backend lint, strict monitor compilation, Bats and C tests; no GTK development dependencies |
| `make lint` | Bash syntax, ShellCheck, and shfmt checks |
| `make test` | CLI/backend Bats and monitor C tests |
| `make format` | Apply the project's shell formatting |
| `make sanitize` | Run monitor C tests with AddressSanitizer/UndefinedBehaviorSanitizer |
| `make session-sanitize` | Run the privileged broker tests with AddressSanitizer/UndefinedBehaviorSanitizer; needs GLib/GIO and JSON-GLib development packages |
| `make gui` | Compile the native GTK4/libadwaita application |
| `make ui-test` / `make test-gui` | Compile the GUI and exercise its protocol parser, argument validation, and GUI/CLI capability parity |
| `make ui-display-test` | Run native window, exact review, and asynchronous subprocess regression tests under D-Bus/Xvfb |
| `make package` | Build the Debian package using `dpkg-buildpackage` |
| `make install DESTDIR=...` | Stage package files in the supplied directory; not a host installer |

The backend suite covers declined confirmations, failed backups/packages/native commands, invalid identifiers, preserved update origins, USB enrollment interruptions and drift, GNOME baseline validation/rollback, installer source/symlink handling, event provenance, bounded monitor parsing, thresholds, cooldowns, and notification state. A mocked successful command does not establish that a host's native package behaves identically.

System repair coverage must exercise the removed sudo activation route, one fixed repair request through both frontends, cancellation before native changes, repeated repair, original-baseline recovery across repeated activation, preserved administrator edits, unsafe files and failed full-policy validation. The production repair must also be exercised with actual `sudo` and `visudo` in an isolated disposable environment; unit fixtures alone do not establish authentication reuse.

`tests/locking.bats` uses real kernel locks and separate processes in private fixtures. It verifies automatic continuation after a reader or expiry worker, priority over new readers, exclusion of simultaneous mutations, bounded failure without a transaction, package-maintenance races, unsafe lock paths, and lock release after persistent CLI operations. Its stalled-worker test runs the actual status worker with a TERM-resistant fixture descendant: GNU timeout kills that owned process group, releases inherited descriptors, and lets the waiting writer proceed without deleting locks or restarting services. Native policy commands remain isolated fixtures.

Worker supervision requires GNU timeout's process-group termination behavior. Ubuntu 24.04 supplies it at `/usr/bin/timeout`; Ubuntu 26.04 supplies `/usr/bin/gnutimeout` through `gnu-coreutils`. The Debian build/runtime dependency and standalone installer ensure a GNU implementation is available. Installing `gnu-coreutils` alongside the default utilities does not switch the system's coreutils provider. CI retains Ubuntu 26.04's default tools and tests OctoShield's explicit GNU selection.

Release tests check coherent versions, fixed documentation/media assembly, package-mapped AppStream/DEP-11 catalogues, and APT indexes. APT tests create disposable packages and a temporary signing key, verify signatures and hash chains, and exercise APT with isolated state; they do not install packages, change host sources, or import keys into your normal keyring. Catalogue preparation uses Python's standard library and `appstreamcli` during the build; the installed application has no Python runtime requirement. Production signing credentials are never required for these tests.

The optional Compose test uses the installed plugin executable directly.
For a standard Docker installation, run the following from the repository root.

```bash
OCTOSHIELD_TEST_COMPOSE=/usr/libexec/docker/cli-plugins/docker-compose \
    bats --filter 'real Compose renderer' tests/containers.bats
```

Adjust the path for your installation. A skip means rendering was untested.
Rendering needs no running daemon. Live recreation and network access require
a disposable stack and a second device.

## Native GUI

```bash
sudo apt-get install pkg-config libgtk-4-dev libadwaita-1-dev libjson-glib-dev \
    xvfb xauth dbus-daemon adwaita-icon-theme librsvg2-common
make gui ui-test ui-display-test session-sanitize

dbus-run-session -- xvfb-run -a env GTK_A11Y=none GSK_RENDERER=cairo \
    build/octoshield-gtk --smoke-test
```

Run the smoke test as an ordinary user. It opens the actual GTK window under a temporary display and exits without applying protections. It verifies startup, not live PolicyKit authentication or GNOME hardware behavior.

The display suite also captures all eight native pages in light and dark themes under `build/screenshots/`. These sixteen images use demonstration/initial data. `scripts/release-assets.sh` checks their PNG headers/dimensions and copies them unchanged with metadata and documentation; it does not establish real hardware protection or upload them.

Protocol tests exercise malformed/oversized JSON, untrusted display text, fixed argument construction, and privileged/unprivileged action separation. Capability tests route the same operations through the compiled GUI argument model and mocked CLI/backend dispatchers. Neither substitutes for clicking the actual controls on a recoverable desktop system.

## Debian metadata and lifecycle

```bash
sudo apt-get install debhelper desktop-file-utils libxml2-utils appstream
bash tests/package.sh
make package
version=$(bash scripts/version.sh)
arch=$(dpkg --print-architecture)
bash tests/package.sh "../octoshield_${version}_${arch}.deb"
```

The archive test uses the local Debian build filename. Distributed assets also include the target Ubuntu release. These package checks inspect desktop/XML/PolicyKit metadata, validate AppStream semantically with `appstreamcli validate --no-net`, and check mocked maintainer scripts, archive ownership/dependencies, and the installed payload; they do not install the package. Offline AppStream validation does not prove screenshot URLs are reachable or that any catalogue has accepted the application.

The **Test lint and package** workflow installs checksum-pinned published packages in separate disposable Ubuntu 24.04 and 26.04 containers. The upgrade baselines are 1.1.0, 1.2.0, 1.2.1, 1.3.1, 1.3.2 and 1.3.3. The 1.3.5 case replaces the published package in place with the candidate and checks the installed payload. While both carry the same version, this tests replacement without a release bump.

The lifecycle fixture checks saved profile assignments, scoped firewall rules and deadlines, connection overrides, remembered devices, monitoring choices, native configuration, user settings and private recovery files. It checks that installation does not select a profile or enroll devices. It also exercises reinstall, removal and purge. The status observer is the only service introduced automatically. Mocked tests cover the older 1.0.0 observer migration. Run the destructive lifecycle test only in a disposable CI system with its explicit isolation flag.

Both build and upgrade containers install their distribution's UFW package without activating firewall policy. Build jobs run `bash tests/ufw-vendor.sh` to check the actual vendor hook files read-only, verify their configuration stays unchanged, and reject an administrator-modified temporary copy. Upgrade jobs checksum-check their native UFW files throughout the package lifecycle test. This catches distribution template/layout differences that isolated command mocks cannot establish.

CI is configured for Ubuntu 24.04 and 26.04 amd64 containers, plus a native window smoke test. The isolated native jobs below establish their specific real firewall, NetworkManager and sudo behaviors. Successful container checks do **not** establish live systemd/PolicyKit/GNOME integration, untested firewall paths, actual USB authorization, suspend/resume behavior, or notification delivery on either Ubuntu release. Initial development used an Ubuntu 24.04 container; live Ubuntu 26 hardware validation remains outstanding.

## Native sudo repair integration

CI runs `bash tests/repair-integration.sh` as root in disposable privileged Ubuntu 24.04 and 26.04 containers. It tests classic sudo on both versions and sudo-rs on 26.04, verifying the selected executable package before each run. The runner creates separate mount, PID and network namespaces and mounts private account, sudo, log and runtime state before invoking production transaction, backup and repair functions. It retains the selected executable links when replacing the fixture's `/etc`, without copying host credentials. It authenticates an actual local fixture account through PAM and real sudo on a pseudoterminal, verifying timestamp reuse before activation, repeated prompts with the retired zero-timeout policy, and restored reuse after cleanup. It also covers repeated activation, original administrator-policy restoration, repeat repair, modified-file refusal and real `visudo` rejection of an invalid historical policy.

The native repair jobs gate release publication. Missing native dependencies or namespace privileges fail the job. These tests establish the scoped sudo recovery behavior; live PolicyKit, desktop-session locking and hardware behavior still require the acceptance checks below.

## Native firewall and packet integration

CI runs `bash tests/firewall-integration.sh` as root in disposable privileged Ubuntu 24.04 and 26.04 containers, using each distribution's actual UFW and iptables packages. The runner verifies that it has entered separate mount, PID and network namespaces before changing native policy. It mounts private configuration, runtime and log filesystems, retains the installed executable alternatives and UFW templates, and creates its own veth interfaces and peer network namespaces. It does not copy host credentials or connect the test network to the host network. Missing native tools or namespace privileges fail the job instead of being reported as a skipped success.

Production transactions, profile documents, recovery commands, native mutations and kernel verification all run together. Only operator consent is automated. A single deterministic interruption is injected after an actual UFW change to check the failed-first-adoption path: the baseline remains available, Access refuses further permission changes, cancellation leaves policy unchanged, and a reviewed retry completes. The main case keeps IP forwarding disabled to exercise UFW's normal `disabled (routed)` display; a second adoption enables forwarding inside the private namespace and checks `deny (routed)` as well.

Real TCP echo listeners on ports 80, 443 and an unrelated port establish packet behavior, with every client path checked before enabling the firewall. The permanent grouped web permission must allow its selected subnet and interface, reject an outside source on that interface, reject the permitted subnet on a different interface, and keep IPv6 closed when only IPv4 was granted. Reload must retain the permanent rules, and grouped revocation must close both web ports while preserving the unrelated permission. The test also creates a real external UFW change, verifies that unreviewed overwrite is refused, and checks that reviewed reconciliation changes tracking only, retains the original baseline and desired profile, and leaves the result pending until explicit application. It repeats recovery after a normal external UFW disable, checking that retained empty vendor chains do not prevent reviewed reconciliation or successful reapplication. Baseline restoration must recover both initially inactive and initially active native policies, including the original IPv4 and IPv6 exception.

The disconnect case uses simulated NetworkManager observations and real TCP connections to verify removal of a grouped permission while retaining a permanent grant. These native firewall jobs gate release publication. They establish the tested host-input packet paths and recovery behavior inside Linux namespaces; they do not establish physical Wi-Fi behavior, desktop/PolicyKit integration, container-published-port isolation, temporary-permission expiry, or uninterrupted established sessions during every firewall transition. The broader live-system limits above still apply outside this explicitly tested scope.

## Hardware acceptance checklist

### Real NetworkManager integration

CI runs `bash tests/networkmanager-integration.sh` as root in disposable privileged Ubuntu 24.04 and 26.04 containers. The script requires a separate network, mount and PID namespace, private D-Bus, and temporary NetworkManager configuration/state. It refuses to run its native checks in the parent network namespace. It starts the real NetworkManager daemon, creates real saved Ethernet profiles on isolated dummy interfaces, invokes production connection-save/reconciliation/recovery functions, and checks persistence after `nmcli connection reload`. It also checks that reconnecting a dummy link changes the active connection identity. The test supplies the service invocation ID because the daemon runs outside systemd. Interactive consent is automated. This is separate from mocked failure-path unit tests and does not establish physical Wi-Fi, resolver, PolicyKit, desktop-session or suspend/resume behavior.

The native checks also create actual saved Wi-Fi profiles and verify auto-connect, MAC and discovery settings across reload and baseline restoration. No physical radio association is claimed. The real integration job is required by release publication. Missing namespace privileges or native dependencies fail the job instead of reporting a skipped integration as success.

Guided-access regression coverage must additionally exercise:

- The effective firewall profile is selected, including a per-control override. The web preset creates TCP 80 and 443 with identical scope/deadline; cancellation changes nothing, revoke closes both, and unrelated permissions remain intact.
- LAN selection lists physical connections and real subnets without offering Docker/VPN bridges as trusted LAN defaults. Test IPv4 and IPv6 separately from an authorized second device, including blocked ingress outside the selected scope.
- The named connection editor retains its override through profile reapplication. Saved changes show pending/unverified runtime state until appropriate evidence is available; reconnect is explicit and reports failures.
- Encrypted root storage, separate unencrypted/unknown home or swap, unsupported filesystems and inspection timeouts produce accurate scoped labels and details. Profile-state failures do not overwrite independent encryption evidence.
- Docker localhost, wildcard, specific-address and host-mode cases report different evidence. A supported Compose repair changes only the reviewed service, retains local and outbound connectivity, and refuses stale plans or unsupported routing modes. Omitting the generated override on a subsequent deployment must not be described as retaining its protection.
- Private source paths and connection/container identities never enter the public status cache. Malformed/oversized structured helper results fail visibly without rendering a truncated permission list as complete.

These checks require live hosts where stated. Mocked unit tests and Xvfb GUI tests do not substitute for second-device network reachability or hardware verification.

Use a disposable Ubuntu Desktop installation or VM with a recoverable console first. USB behavior also requires representative physical hardware. Take a snapshot/backup, confirm recovery credentials, retain a trusted keyboard, and use only a network you own or are authorized to test.

1. **Package/application:** install the matching `.deb` with APT, find the OctoShield icon, open its native window as the GNOME user, and verify `/usr/bin/octoshield`. Confirm installation applies no protections and the system administrator dialog unlocks the application. Refresh devices and perform multiple reviewed actions without repeated authentication; close/reopen and verify a new unlock. Lock the desktop and the application separately, and verify both revoke authorization while native protection stays active. Test cancellation, wrong passwords, and a standard desktop user authenticating with an eligible administrator identity. Confirm the GTK process and user settings remain unprivileged. Compare equivalent GUI/CLI operations.
2. **Standalone/coexistence:** install the CLI on a system without desktop packages and check its terminal menus. On a disposable desktop with both installation types, inspect command resolution and effective monitor units; package upgrades/removal must not delete the standalone program or native protection settings.
3. **Firewall:** inspect IPv4/IPv6 UFW policy. From an authorized second host, test a deliberately opened local service and verify unsolicited access is blocked. Confirm normal outbound traffic works. Test Docker-published ports independently; do not assume UFW covers them.
4. **USB:** enroll only known devices. Reconnect the trusted keyboard, mouse, dock and internal peripherals. Insert an expendable unfamiliar storage device and test HID/network-adapter classes where available; verify they remain unauthorized. Test temporary/permanent approval, reconnect, port movement, and current blocking in both interfaces; verify the documented manual revocation procedure separately.
5. **Startup/recovery:** reboot, suspend/resume, change docks, and exercise the documented USB recovery boot. Verify interrupted enrollment is reported as incomplete and does not silently trust a newly attached device. Decline a GUI confirmation and inspect recorded partial changes.
6. **Networking:** verify existing Wi-Fi profiles do not autoconnect after manual disconnect/reboot. Reconnect and inspect effective MAC/discovery settings. Check IPv6, enterprise Wi-Fi certificate validation, captive portals, and any required VPN. Choose new-profile autoconnect explicitly.
7. **Desktop/authentication:** check five-minute idle lock, immediate lock on blanking, lack of automount, and available RDP/VNC controls. Restore the saved baseline. Verify the GUI password action opens GNOME Settings → System → Users and does not change the system sudo timeout. On a disposable installation with the legacy zero-timeout policy enabled, upgrade, open **Recovery → Retired settings → Repair system**, review the detected policy and confirm cleanup. Verify a fresh normal-user sudo authentication can be reused by a second harmless command in the same terminal when the prior administrator policy allows it. Repeat repair and verify no extra policy changes. Exercise cancellation, locally modified files, original custom policy, and repeated old activations; preserve conflicts and report failed validation. Confirm the GUI still uses one application unlock for multiple reviewed actions.
8. **Updates/confinement:** inspect unattended-upgrades origins/timers and simulate with `sudo unattended-upgrade --dry-run --debug`; review `sudo aa-status` and existing complain/disabled profiles. Apply pending updates separately on a trusted network and reboot if required.
9. **Notifications:** enable collector and notifier, then generate authorized firewall blocks, harmless failed sudo authentication, and a rejected USB device. Check thresholds/cooldowns, sanitized messages, and unavailable/resumed behavior after restarting collection. Verify log rotation on the target host; kernel/logger rate limits affect observed counts.
10. **Office/removal:** allow one subnet/port and trusted connection, verify other protections stay active, remove that exception, and restore one selected configuration. Upgrade/remove the package and confirm UFW/USB policies, user settings and backups remain intact while its monitoring processes stop on removal.

11. **Profiles and overrides:** adopt Conference, change only USB to Office, and confirm the dashboard describes the mixed state. Copy preferences only, then separately test a reviewed permission transfer. Check that an inactive profile saves without applying and an active edit applies only changed assignments. Switch repeatedly, restore each original baseline, introduce a deliberate external change, and verify it is reported before replacement. Inject a failed native operation and check that its area never appears fully applied.
12. **USB profile boundaries and guided review:** remember a device in Office, switch to Conference while it remains attached, and verify it becomes blocked unless Conference separately authorized it. Insert an unfamiliar device with the application open and with the USB prompt agent active while the window is closed; verify the guided review, correct effective profile, allow-once/remember choices and post-action state. Verify USB prompts work independently of optional event notifications and that their preference disables prompts without changing USBGuard policy. Close/cancel a review and verify the attachment stays blocked without a repeated prompt loop; reopen the USB page to review it deliberately. Test allow-once expiry, forget/reconnect, device replacement during confirmation, profile changes while the review is open, multiple simultaneous insertions, and mounted storage refusal. Confirm a locked or inactive session never approves an insertion and a deferred request is offered after unlock.
13. **Scoped access and expiry:** permit a test port only on the chosen interface/source, verify other sources remain blocked, and test IPv6 separately. Change the selected connection during review and verify the grant is refused even on a reused subnet. After activation, verify the displayed subnet and interface scope and explicitly stop sharing before changing networks. Confirm the kernel rejects new connections at the UTC deadline while the GUI is closed, the observer is stopped, cleanup is locked, or the app has been removed; distinguish existing established sessions from new connections. Refuse timed grants if kernel time matching is unavailable, without an untimed fallback. Check that finite grants are absent from persisted UFW rules, disappear on reboot/reload, and never reopen automatically; only explicit application may restore an unexpired permission. Compare OctoShield's kernel observations with `ufw status`, which omits runtime-only grants. Refuse new timed grants without an enabled, running observer. Stopped/stale observers and policy conflicts must remain visible. Test printer access without altering unrelated firewall or USB settings.
14. **Additional observations and upgrades** — Check Thunderbolt/USB4, Secure Boot and storage findings on supported and unsupported hardware. Open a matching candidate package on a recoverable test installation. Authenticate with the package manager and verify the upgrade preserves assignments and permissions. In **About OctoShield → Application updates**, check online and then offline. The second check must remove any earlier download link.
15. **Container and uplink alerts** — Recreate a disposable Compose stack with unchanged bindings. Check for silence during bridge churn. Broaden one test binding in isolation and check that one alert opens that service. Verify the saved LAN permission opens when a real uplink change affects it. Check access from an authorized second device separately.
16. **Privacy and recovery** — With one network offline and discovery unverifiable on the active network, change the offline entry’s saved automatic connection setting. Review that field, save a choice and reopen the editor. Verify the decision persists, the active link stayed connected and no unrelated difference was accepted. Inspect private Activity records and test a missing original baseline and a partial restoration.

Record Ubuntu/kernel/package versions, hardware, and actual results in the PR or follow-up issue. Do not attach connection secrets, sensitive journals, USB serial numbers, or private snapshots publicly. An acceptance item is complete only after it has actually been exercised.

### Warning and permission checks

- In both clients, allow a timed LAN permission with **Stop sharing when this network disconnects**. Close the app. From a second device, confirm new connections work before disconnect and stop after cleanup. Reconnect with the same saved network and repeat on a different network using the same subnet. Verify neither restores access. Test abrupt loss, a missed event, a busy lock and a NetworkManager restart. Check the original kernel deadline even if cleanup is delayed. Verify timer-only and permanent grants and pending edits are unchanged.
- With two permissions on one interface, interrupt observation. Recover with unchanged readings, then repeat with a changed uplink and a broader published service. Expect one review of both permissions after two fresh uplink observations and one separate service alert. Recreate the same service inside and outside the 180-second grace period. Check for zero network alerts from bridge changes.
- Change a saved setting beyond the first page while the active connection has an unavailable resolver check. Follow the warning to the offline field. After **Restore**, change the inherited default and verify the entry follows it. Repeat with **Keep** and verify the exception persists. A removed target must never select another entry for mutation.
- Change one system service among several. Follow **View services** to its unit, verify the expected and observed states, correct the difference and recheck it. Repeat after removing the target. Check that inspection leaves firewall access unchanged.

## Shared desktop checks

Run `make ui-display-test` in an isolated graphical test environment. The native window fixture exercises the eight destinations, the 1366 × 768 layout, the 800 × 600 layout with larger text, sidebar navigation, light and dark screenshots, and a separate high-contrast run. The fixtures use synthetic data and test the helper protocol through private pipes.

For desktop acceptance, follow an Overview finding to its control using the keyboard. Check that Refresh obtains a new observation and preserves unresolved findings. Cancel a review, then lock the desktop during another preview and verify that unlocking restores no old choices, identifiers, output or approval. Test suspend, resume, logout and real PolicyKit separately on a recoverable machine. A display fixture does not establish live hardware behavior.

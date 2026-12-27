# OctoShield

Ubuntu laptop protection for conferences and everyday work, with a **native GNOME application and a standalone terminal interface**. Maintained by [Vast Development Method](https://www.vdm.io) as part of the [Octoleo](https://github.com/octoleo) suite, OctoShield uses Bash and C to configure Ubuntu's established firewall, USB authorization, confinement, authentication, and update mechanisms.

Choose Conference, Public, Office or Home. Customize a profile, copy its preferences or override one protection. The Dashboard shows the latest observations for each protection. Closing OctoShield leaves protection in place.

**Supported targets:** Ubuntu 24.04 and 26.04 with systemd; desktop features require a normal GNOME session. Container/unit tests and a graphical smoke test do not establish live hardware protection. Complete the [hardware acceptance checklist](docs/testing.md#hardware-acceptance-checklist) on a spare installation before relying on this at an event.

This guide describes the current source tree. Published packages may have different menus until the next release.

## Choose your installation

| Distribution | What you get | Requirements on the laptop |
| --- | --- | --- |
| Downloadable `.deb` | Native OctoShield application/icon, `octoshield` CLI, precompiled monitor, and privilege helper | Matching Ubuntu release and architecture; APT resolves runtime dependencies. No compiler is required. |
| Standalone CLI | `octoshield` terminal menus and the same system controls | Bash, local systemd terminal, and compiler/build dependencies installed by the bootstrap. No GTK/libadwaita or GNOME desktop dependencies are installed. |

Read the [feature guide](docs/features.md) for the complete capability overview and [distribution guide](docs/distribution.md) for permissions, upgrades, removal, and release preparation. The package retains its native application description, developer details, icon, and AppStream metadata. An optional signed APT repository lets Ubuntu's package tools deliver future updates after you explicitly add its source; see [repository updates](docs/distribution.md#updates-through-a-signed-apt-repository).

### Subscribe to the OctoLeo APT feed

After the first VDM publication, the [OctoLeo installation page](https://get.vastdevelopmentmethod.com/assets/install.html?owner=octoleo) lists `octoshield` for Ubuntu 24.04 (`noble`) and 26.04 (`resolute`), both `amd64`. OctoVault and OctoShield share this subscription.

Set up the feed once per machine. From a trusted checkout, run
`sudo bash scripts/configure-vdm-apt.sh` to verify the [signing key fingerprint](.github/vdm-apt-fingerprint)
and create `vdm-octoleo.sources`.

If you already use the feed, skip setup. To avoid requests for the `i386` index,
check the OctoLeo entry in `/etc/apt/sources.list.d/` and keep its suite and keyring.

- In a `.sources` file, add `Architectures: amd64` above `Signed-By:` if missing.
- In `gitea.list`, put `arch=amd64` before `signed-by=` inside the brackets on the OctoLeo line.

```bash
sudo apt update
apt-cache policy octoshield
sudo apt install octoshield
```

Check that the candidate comes from `get.vastdevelopmentmethod.com` and the matching Ubuntu suite. Launch `octoshield-gtk` from your user session. Later, use `sudo apt update && sudo apt install --only-upgrade octoshield` to update, or `sudo apt remove octoshield` to remove the application. Keep the OctoLeo source if another installed package uses it.

### Desktop application and CLI: install the package

Download an installable package from the public [latest release](https://github.com/octoleo/octoshield/releases/latest). No GitHub account or source checkout is needed. Use the links below once v1.4.3 is published.

| Ubuntu / architecture | Download | Package install command for version 1.4.3 |
| --- | --- | --- |
| Ubuntu 24.04 / amd64 | [Package](https://github.com/octoleo/octoshield/releases/download/v1.4.3/octoshield_1.4.3_ubuntu24.04_amd64.deb) · [Checksums](https://github.com/octoleo/octoshield/releases/download/v1.4.3/SHA256SUMS-ubuntu24.04) | `sudo apt install ./octoshield_1.4.3_ubuntu24.04_amd64.deb` |
| Ubuntu 26.04 / amd64 | [Package](https://github.com/octoleo/octoshield/releases/download/v1.4.3/octoshield_1.4.3_ubuntu26.04_amd64.deb) · [Checksums](https://github.com/octoleo/octoshield/releases/download/v1.4.3/SHA256SUMS-ubuntu26.04) | `sudo apt install ./octoshield_1.4.3_ubuntu26.04_amd64.deb` |

Choose the package matching **both your Ubuntu release and CPU architecture**:

```bash
sed -n 's/^VERSION_ID=/Ubuntu version: /p' /etc/os-release
dpkg --print-architecture
```

Do not install a package built for Ubuntu 26.04 on Ubuntu 24.04 or use an `amd64` package on an `arm64` laptop. The automated package matrix currently provides amd64 builds; other architectures require a matching [source build](docs/packaging.md). Verify the artifact or release with its matching checksum file, for example `sha256sum -c SHA256SUMS-ubuntu24.04`. A checksum detects transfer changes but is not independent publisher authentication.

Use the matching command above, or this interactive command for the actual downloaded filename. APT resolves runtime dependencies:

```bash
read -e -r -p 'Path to the downloaded OctoShield .deb: ' package_file
if [[ -f $package_file && $package_file == *.deb ]]; then
    sudo apt install "$(realpath -- "$package_file")"
else
    printf 'Choose an existing .deb file.\n' >&2
fi
```

Open **OctoShield** from GNOME or run `octoshield-gtk` as your normal desktop user. OctoShield offers Ubuntu’s administrator dialog once at launch. Cancel to stay locked and choose **Unlock OctoShield** when ready. Only the fixed helper receives administrator privileges. Installation starts the background status observer. Profile selection, USB enrollment and security-event collection all require your approval.

Open **About OctoShield → Application updates** for a manual release check. **Download Debian package** appears only for an exact matching newer build. **View releases** opens GitHub. If the check fails, the previous package link is cleared.

Upgrade with the matching package for your Ubuntu release using APT or Ubuntu’s package installer. This preserves policies, saved preferences and recovery snapshots. The equivalent terminal release check is `octoshield updates check`.

Let active changes finish before upgrading. Leave the installation and lock files in place. See [upgrade troubleshooting](docs/distribution.md#upgrade-troubleshooting) and [operation recovery](docs/recovery.md#operations-and-automatic-recovery).

The package also installs `/usr/bin/octoshield`:

```bash
octoshield
```

If you previously installed the standalone version, `/usr/local/bin/octoshield` may take precedence in your shell. The package leaves that installation intact and reports it. Use **`/usr/bin/octoshield`** to select the packaged CLI explicitly; the app always uses the packaged helper. See [migration and removal](docs/recovery.md#package-upgrades-coexistence-and-removal).

### Standalone CLI: source checkout

For CLI-only use, install from the public release checkout. With Git available:

```bash
git clone --branch v1.4.3 --depth 1 https://github.com/octoleo/octoshield.git
cd octoshield
bash src/octoshield install
```

If needed, install Git with `sudo apt-get install git`. The standalone installer compiles only the C monitor, installs `/usr/local/bin/octoshield` and `/usr/local/lib/octoshield`, and immediately opens guided terminal setup. It does not install the graphical application or its libraries. On a machine without GNOME, system controls remain usable and GNOME-only actions report the missing session.

Run from a **normal local terminal**, without prefixing the entire tool with `sudo`. System changes request elevation; user settings remain in your session. Hardening is refused over SSH. Subsequent runs need only `octoshield`.

The original public bootstrap command remains the CLI-only entry point:

```bash
bash <(curl -fsSL "https://raw.githubusercontent.com/octoleo/octoshield/refs/heads/main/src/octoshield")
```

The bootstrap follows `main`, which may contain changes newer than the latest release. It resolves `main` once and downloads every implementation file from that immutable commit; this provides consistency, not independent code signing. There is no `--ref` switch: use the release checkout above to install a specific release.

Re-run the same standalone installation procedure to update its program files. System policy and trusted-device rules remain in place. See [recovery](docs/recovery.md) before switching between standalone and package installations.

## Profiles and verified status

Conference and Public restrict Wi-Fi autoconnect, local discovery and sharing. Office and Home keep incoming connections and local discovery restricted. They can restore the original printing and Bluetooth settings. Wi-Fi autoconnect follows Ubuntu’s saved choice unless a known previous choice is being restored or an exception applies.

Use **Settings → Profiles** or `octoshield profile` to review saved choices. A switch covers firewall, USB, network privacy and sharing services. Review any individual assignments it will replace. Optional monitoring, security updates, AppArmor and screen locking stay independent.

For first USB setup, review attached devices in **Devices → Set up** or run `octoshield apply usb`. Previewing a switch never enrolls hardware. If UFW is missing, OctoShield offers to install it before asking for confirmation to change firewall policy.

```bash
octoshield status
octoshield profile list
octoshield profile create workshop conference preferences
octoshield profile apply conference
octoshield profile apply office usb
```

The last command assigns only USB to Office. Check the override on the Dashboard and verify the observed state after applying.

**Save profile** stores preferences for an inactive profile. **Save and apply** reviews changes to protections already using the profile. Under **Services**, **Bluetooth service** controls the daemon for the whole computer. Use Ubuntu’s Bluetooth settings for pairing. Keep another input device available before disabling Bluetooth. Use **Advanced options** for individual assignments.

**Create profile** copies preferences by default. **Also copy permissions** transfers eligible incoming rules with their existing deadlines, connection exceptions and USB approvals. Grants tied to the current network activation stay behind. The guided terminal menu defaults to preferences too. For compatibility, omitting `preferences` from `profile create` requests a reviewed transfer. Deleting an unused custom profile removes its saved rules and approvals.

If a switch stops, review the affected control and retry the same profile. OctoShield rechecks previous successes and retries outstanding steps. A later individual assignment or restore is respected. See [recovery after an incomplete switch](docs/recovery.md#profiles-overrides-and-restoration).

The individual terminal commands below save changes first. Apply just the firewall and services assignments for the Workshop profile to allow TCP port 443 from a subnet for thirty minutes and enable printing. Review each assignment because it also applies that profile’s other settings for the selected control.

```bash
octoshield profile rule-add workshop 443 tcp 192.168.1.0/24 wlan0 30
octoshield profile set workshop services.printing enabled
octoshield profile show workshop
octoshield profile apply workshop firewall
octoshield profile apply workshop services
```

Rules accept TCP or UDP, an IPv4 or IPv6 address or subnet, and an interface name. `any` allows any source or interface. Zero minutes creates a permanent UFW exception. A timed rule saved through the profile editor starts its deadline when saved. Application requires a running, enabled observer and kernel time matching. The kernel stops new connections at the UTC deadline even if OctoShield is closed or removed. The observer removes verified expired entries and updates the saved rules. A reload or reboot can end access sooner. Restore still-unexpired permissions explicitly by applying the profile.

Use `octoshield status` and `octoshield profile show workshop` to compare live state and saved deadlines. `ufw status` omits temporary runtime permissions. Low-level profile edits take effect on Apply. Switching removes obsolete exceptions before adding the destination’s rules. Established sessions may continue.

The terminal accepts `network.autoconnect`, `network.discovery` and `monitor.enabled` (`true` or `false`). Autoconnect `true` leaves Ubuntu’s choices alone unless restoring a known previous choice. The service keys `services.printing`, `services.bluetooth`, `services.ssh`, `services.discovery`, `services.samba` and `services.remote_desktop` accept `enabled`, `disabled` or `baseline`. The last option restores the captured service state.

`octoshield profile restore firewall` restores the saved pre-profile firewall state; omit the control to restore available baselines for every managed area. Restoration is an explicit, reviewed change. If another administrator or application changed managed settings, OctoShield reports the conflict instead of silently overwriting it. Configuration snapshots are not a whole-system rollback. See [profile behavior and recovery](docs/recovery.md#profiles-overrides-and-restoration).

## Guided access and actionable findings

Open **Firewall → Add firewall rule…**, choose **Web server · HTTP + HTTPS**, then select the network and duration. Select **Review rule…** to check TCP ports 80 and 443 together. Choose **Apply change** to confirm. Other choices include incoming SSH and custom ports. The equivalent terminal workflow is `octoshield access`.

Use **Edit** to change one permission or **Stop sharing** to withdraw its verified rules. Edits preserve the deadline unless you change it. Saved but inactive permissions grant no access. When closure is uncertain, inspect the firewall and test a new connection. Established sessions may continue.

OctoShield rechecks the active network, subnet and interface before applying a grant. Timed access starts after confirmation. First adoption can replace existing defaults and exceptions. Review that wider change separately.

**Stop sharing when this network disconnects** is on by default for new timed permissions on a detected LAN. OctoShield asks NetworkManager which connection is active and withdraws the permission when that activation ends or can no longer be verified. Reconnecting requires a new approval. Turning the option off keeps the usual timer. Permanent and existing permissions are unchanged.

UFW matches the subnet and interface. Another network can reuse both before cleanup finishes, especially after a sudden disconnect. **Stop sharing before switching to an untrusted network.** The kernel timer still limits new connections. Select each required IPv4/IPv6 subnet explicitly. Docker-published ports follow a separate packet path.

For a failed change, open **Firewall → Firewall recovery**. Review the available actions before applying a saved profile, accepting external changes or restoring the original firewall. The pending permission requires separate approval. See [firewall recovery](docs/recovery.md#recover-a-failed-firewall-change).

Use Ubuntu’s network settings to join, rename, reconnect or remove a network. In **Settings → Profiles**, review automatic connection, local discovery and the private Wi-Fi address. On the dashboard, each protection’s **⋮** menu gives you shortcuts, a status refresh and optional details. **Review privacy** opens the affected setting, including for offline networks. A new or renamed connection alone requires no review.

Choose **Use profile** to apply the profile setting or **Approve & remember** to keep a supported value for this connection in the assigned profile. This choice leaves firewall access unchanged. In `connections save`, use `restore` or `accept` respectively. The `keep` argument leaves the field untouched. See [reviewing external changes](docs/recovery.md#network-profiles).

Saving never interrupts the link. Automatic connection needs no reconnect. A pending address change takes effect after reconnection. Network privacy checks the active connection and its resolver separately. If Ubuntu restricts discovery further, **Advanced** explains the difference. If it allows more than requested or the check cannot finish, use **Check again**. **Reconnect** appears when saved settings need a new connection.

**Dashboard → Sharing services** shows expected and observed service states. After resolving a difference, choose **Recheck this service**. The terminal equivalent is `sudo octoshield diagnostics show services`.

**Settings → System checks** opens the selected **Inspection**. Check root, home and swap encryption separately. Review Docker bindings and forwarding in context. Private configuration evidence stays out of the public status cache. In a terminal, use `octoshield diagnostics`.

For supported Compose services, **Settings → System checks → Docker ports** offers a concrete proposal to bind published ports to localhost and recreate only the selected service. The operation runs as your normal user with your existing Docker access; it never executes project Compose files as root. Automatic repair requires Docker Engine 28 or newer, Compose 2.24.4 or newer, a single matching running service, ordinary bridge NAT, and eligible user-owned source files. Daemon configuration evidence must be readable and must not enable direct routing or disable Docker filtering. Unsupported or changed configurations receive an explanation instead of a guessed repair. Verification checks published host bindings and the recreated service configuration; it does not certify every custom routing or firewall path.

The repair writes a dedicated `.octoshield/SERVICE.local.yaml` port override in the project and retains Docker forwarding and outbound networking. **Future deployments must include this override**, using the exact command shown in the plan; omitting it can restore the original broader bindings. The original Compose files are not rewritten. **Applied configuration** (`.octoshield/SERVICE.reviewed.json`) pins the current image for this recreation and contains the resolved model. It can contain secrets. Keep it private, exclude it from reports and back up the original project separately. The permanent port override does not pin future image upgrades. Recreation retains mounted volumes but replaces unmounted changes in the container's writable layer. Inspect and verify the result before relying on it, including access from another device. Use `octoshield containers` for guided selection without copying an ID or review token.

## Desktop workflow

Use **Cancel** to stop a pending sign-in. **About OctoShield** provides version, license, support and manual update details.

The sidebar collapses on narrow windows. Use **F9** to toggle it, **Ctrl+R** to refresh the current view and **Ctrl+L** to lock the app. Locking or closing the window clears private views and pending approvals. Already approved work can finish safely and active protection stays in place.

| Page | Actions |
| --- | --- |
| Dashboard | Check the last observation, choose a profile or retry an unfinished switch. |
| Firewall | Allow a service, edit a permission, stop sharing or recover a failed change. |
| Devices | Set up USB protection, decide pending requests and manage approvals. |
| Activity | Inspect changes, failures and optional event counts. Review restore points and retired settings. |
| Settings | Edit profiles and privacy exceptions, configure alerts, inspect system checks and open Ubuntu settings. |

Successful changes update the page quietly. Use **View latest result** to reopen details. On failure, expand **Technical details** to inspect private output locally. **Copy diagnostic report** includes only versions, operation category, outcome and any exit code.

## Individual baseline controls

These commands remain available for initial setup and deliberate individual hardening. `apply firewall`, `apply network` and `apply services` select Conference for that control through the shared profile engine. Use profile edits and switches to keep intended settings and restoration baselines coherent.

| Control | Behavior and practical effect |
| --- | --- |
| `firewall` | Prepares/installs UFW when needed, saves the original policy, and applies the Conference firewall profile after review. Enables IPv4/IPv6 filtering, denies unsolicited inbound and forwarded traffic, permits outgoing traffic, and replaces inbound exceptions with the profile's rules. Never uses `ufw reset` or deliberately disables an active firewall during a switch. |
| `usb` | Enrolls the physically reviewed connected device set with port-bound USBGuard rules. Unknown storage, keyboards, network adapters, and other USB devices remain blocked pending administrator authorization. USBGuard's D-Bus bridge is masked; policy IPC is root-only. |
| `network` | Disables autoconnect for existing Wi-Fi profiles, enables private stable Wi-Fi MAC addresses and randomized scanning, and disables LLMNR/mDNS in existing profiles and defaults. Reconnect manually to apply profile changes. IPv6 remains enabled. |
| `services` | Stops and masks installed SSH services/socket, Avahi, CUPS services/socket/path, Bluetooth daemon, Samba, and system GNOME remote desktop. Printing, Bluetooth input and inbound SSH may stop. Per-user sharing services require separate review. |
| `updates` | Enables daily unattended updates and appends official Ubuntu security/ESM origins while retaining administrator origin policy. Automatic reboot is disabled. This does not prove all pending updates have already installed. |
| `apparmor` | Enables AppArmor and reloads installed profiles in their existing modes. It does not force complain/disabled profiles into enforcement or confine every application. |
| `monitor` | Enables the system collector. Changes to a managed collector use its effective monitoring profile. Choose desktop notifications separately. |
| Desktop settings | Locks after five idle minutes, locks immediately on blanking, disables media automount/autorun, and disables available per-user GNOME RDP/VNC backends. Missing optional sharing controls are reported. System remote login is handled separately by the services control. |

Network privacy settings do not force newly created Wi-Fi profiles to disable autoconnect. Deselect automatic connection when adding a conference network. MAC-registered office networks may need an explicit per-profile adjustment. LLMNR/mDNS changes affect local discovery and depend on the DNS backend; Avahi is disabled through the services control.

**Docker/container-published ports can bypass UFW's normal host filtering.** Use **Settings → System checks → Docker ports** to review individual bindings and supported local-only Compose repairs. OctoShield preserves Docker's own firewall rules and required forwarding. Virtual machines, rootless runtimes, host networking and other unsupported paths retain explicit inspection limits; a UFW indicator does not certify those paths.

## Everyday commands

```bash
octoshield status
octoshield apply firewall
octoshield apply usb
octoshield apply network
octoshield apply services
octoshield desktop apply
octoshield apply updates
octoshield apply apparmor
octoshield apply monitor
octoshield monitor enable-desktop
```

Run the controls you choose; this list is not an unattended installer. Disruptive controls request confirmation; system actions create private change records. `status` reads the verified protection summaries and exposure findings; `inspect` requests a fresh privileged inspection. An active service is not proof of complete protection; verify effective policy and hardware behavior.

```bash
sudo ufw status verbose
sudo aa-status
octoshield usb list
octoshield monitor status
octoshield backups
octoshield repair
octoshield recovery
```

`octoshield password` calls the system's normal `passwd` interface for your current user. **Settings → GNOME session → Open Accounts** opens GNOME’s user settings; it does not create a separate OctoShield password. OctoShield never receives or stores your password. Changing it also changes that account's normal login password; desktop keyring/vault synchronization is outside OctoShield's scope.

## Repair after an update

Use **Activity → Retired settings → Review** or `octoshield repair` to inspect applicable cleanup. Check the proposed change before confirming. The operation records a private snapshot and verifies the result.

Earlier releases could set `timestamp_timeout=0` in `/etc/sudoers.d/99-octoshield`. Repair removes the unchanged generated policy or restores the verified original. Locally modified or unsafe files require [manual review](docs/recovery.md#repair-retired-octoshield-settings). Upgrading alone leaves the existing policy in place.

## USB approval

Before setup, remove **all untrusted devices**. Keep trusted input devices, required hubs, docks and built-ins connected. Have a recovery method ready. Physically identify each item before confirming. OctoShield rechecks the device set before enabling USBGuard. Repeating setup retains existing approvals. An unmanaged USBGuard installation requires manual review.

For a blocked device, **Allow once** grants temporary access and **Remember** saves the device and port for the USB profile shown. **Keep blocked** or cancelling grants nothing. The packaged agent can prompt while the window is closed. Turning off **Ask when a new device is connected** leaves enforcement in place.

**Block now** stops current access. **Allow now** resumes a blocked, remembered device. **Forget** removes its approval from this profile and blocks it if connected. Unmount storage first. Forgetting an unplugged device leaves other temporary approvals intact. Use `octoshield usb` to review devices in a terminal.

For the explicit CLI commands, first check the current device ID and physically verify the attachment.

```bash
octoshield usb list
read -r -p 'Physically reviewed device ID: ' device_id
octoshield usb allow "$device_id"
```

Temporary approval lasts until reconnection, daemon restart, or a USB profile switch. To remember the reviewed device and port for the current USB profile only:

```bash
octoshield usb allow "$device_id" --permanent
```

`octoshield usb block "$device_id"` blocks the attachment. `octoshield usb forget "$device_id"` also removes its approval. Switching USB profiles reevaluates devices and ends temporary access. Safely unmount affected storage first. Use `octoshield usb enroll office` to prepare Office after physically checking each device. Legacy approvals remain available for explicit restoration.

CLI USB approval expires sudo's cached authentication timestamp. The GUI unlocks its fixed administrator session through PolicyKit; OctoShield never reads, stores or replays a password. The system decides which accounts qualify as administrators and presents its identity chooser when needed. Membership in the Unix `root` group is not the authorization rule. A standard user can proceed only when the system accepts an administrator's authentication. Closing and reopening the application requires a new unlock; local PolicyKit rules still govern authentication. `NOPASSWD`, custom PolicyKit rules or existing root access cannot be neutralized by an application prompt. Device fingerprints/descriptors can be spoofed. Trusted hardware, firmware, physical supervision and a locked screen remain necessary. Devices may need approval again when moved to another port.

## Security notifications

The optional collector counts new UFW blocks, sudo/SSH authentication failures and USBGuard decisions. The desktop notifier reads counters without access to raw logs. Opening the app leaves the running notifier alone. A verified loss of monitoring triggers one alert until recovery. A pending USB device uses the approval prompt or a fallback notification. Counting a USB event sends no second prompt.

Desktop notifications are optional for the standalone CLI. On a GNOME system, install `libnotify-bin` if `notify-send` is missing, then enable notifications for your user. The `.deb` includes it as a runtime dependency. The collector itself does not require desktop libraries.

| Observed event | Alert threshold |
| --- | --- |
| UFW block log entries | 5 within a 60-second aggregation window |
| sudo/SSH failure log entries | 5 within a 60-second aggregation window |

Use **Settings** to manage optional collection and desktop notifications separately. **Activity** shows event counts. Use `octoshield monitor logs` for the journal.

A confirmed network change opens one alert for affected permissions. A broader Docker binding opens the affected service for review. Ordinary network changes without affected permissions, bridge churn and equivalent Compose restarts stay quiet. Alerts never change routing, profiles, Traefik or firewall settings.

Each burst alert has a five-minute cooldown. Counts reflect logged events only. Rate limits can hide events and a count alone cannot establish a compromise.

USBGuard audit-log retention/rotation remains the distribution or operator's responsibility. OctoShield follows the audit file by name across rotation but installs no rotation policy; daemon reopening after rotation still needs host validation. The collector itself stores only bounded ephemeral counters under `/run/octoshield`.

```bash
octoshield monitor status
octoshield monitor logs
sudo journalctl -u octoshield-monitor.service -n 50 --no-pager
journalctl --user -u octoshield-notify.service -n 50 --no-pager
octoshield monitor disable-desktop
```

Disabling desktop notifications does not disable the firewall, USB policy, or system collector. `octoshield monitor disable` stops the collector after confirmation while retaining preventive policies; `octoshield apply monitor` enables it again. GNOME notification settings, Do Not Disturb, session state, and log availability affect delivery. Blocked probes are not proof of compromise. Passive packet sniffing, every application login failure, and all possible attacks cannot be detected by this monitor.

## Office adjustments and recovery

The `octoshield office` menu uses the same firewall, network and service controls. Its service shortcut enables the requested group through the assigned service profile where managed. Firewall access requires separate approval.

`octoshield desktop restore` restores only the saved GNOME settings from before first apply. System snapshots are private and are not automatically reapplied; see [docs/recovery.md](docs/recovery.md) for targeted recovery, partial failures, and USB lockout instructions.

**Activity** lists recent private records, including unsuccessful work. A record alone cannot restore settings. Review **Restore original settings** for one control or **Restore all** for managed protections.

`octoshield backups` lists system configuration snapshots. Use `octoshield backups --json` for up to 50 recent Activity records. Root-only permissions restrict access. OctoShield does not separately encrypt snapshots or back up personal files.

## Scope and limits

This is preventive host hardening with limited event visibility, not an intrusion-detection guarantee. Disk encryption and Secure Boot are **inspected only**, not configured. USB devices can interact during early boot or before USBGuard starts; OctoShield does not configure an initramfs device policy. It cannot defeat invasive physical attacks, firmware compromise, malicious already-trusted devices, or vulnerabilities in permitted software. Browser/password/SSH vaults reduce credential exposure but do not make the browser or operating system immune to compromise.

Keep the OS and applications patched, lock the screen when leaving the laptop, avoid unfamiliar devices, and use authenticated HTTPS and a trusted VPN where appropriate. Configure enterprise Wi-Fi certificate validation correctly. These practices and firmware settings complement the controls; OctoShield does not configure a VPN, impose a browser policy, or replace backups.

## Development

On Ubuntu 26.04, also install `gnu-coreutils` with APT before running tests; [testing prerequisites](docs/testing.md#cli-and-shared-backend) explain the GNU supervisor requirement.

```bash
sudo apt-get install build-essential bats shellcheck shfmt jq apt-utils gnupg appstream python3
make check
```

`make check` runs the CLI/backend lint, build, and isolated tests without requiring GUI development libraries. To build and test the desktop application:

```bash
sudo apt-get install pkg-config libgtk-4-dev libadwaita-1-dev libjson-glib-dev
make gui
make ui-test
```

`make package` builds the `.deb` after Debian build dependencies are installed. Other targets include `make test`, `make lint`, `make format`, and `make sanitize`. See [testing](docs/testing.md), [packaging](docs/packaging.md), [distribution and release preparation](docs/distribution.md), [contribution guidelines](CONTRIBUTING.md), and [security reporting](SECURITY.md).

### Publish the next release

On a review branch, increment the version with `bash scripts/version.sh --bump patch` (or `minor` / `major`), review the generated release notes and run `bash scripts/version.sh --check`. For an exact version, use `--set X.Y.Z`. Merge the reviewed change into `main`: once all tests and package checks pass, CI creates the version tag and publishes the Debian packages under [Releases](https://github.com/octoleo/octoshield/releases). A version that is already published is left unchanged.

To retry publication of the current version, open **Actions → Test lint and package → Run workflow**, choose `main`, and enable `publish`. Leaving `publish` disabled runs tests and produces review artifacts only. GitHub supplies the release token automatically; no custom release secret is needed. For the shared OctoLeo feed, configure the [VDM publisher](docs/distribution.md#publish-to-the-vdm-registry). See the [release procedure](docs/distribution.md#versions-and-release-publication) for commands and safeguards.

Native interfaces: [NetworkManager configuration](https://networkmanager.dev/docs/api/latest/NetworkManager.conf.html), [nmcli](https://networkmanager.dev/docs/api/latest/nmcli.html), [Ubuntu automatic updates](https://ubuntu.com/server/docs/how-to/software/automatic-updates/), and [USBGuard documentation](https://usbguard.github.io/documentation/).

Licensed under [Apache-2.0](LICENSE).

# OctoShield

Ubuntu laptop protection for conferences and everyday work, with a **native GNOME application and a standalone terminal interface**. Maintained by [Vast Development Method](https://www.vdm.io) as part of the [Octoleo](https://github.com/octoleo) suite, OctoShield uses Bash and C to configure Ubuntu's established firewall, USB authorization, confinement, authentication, and update mechanisms.

The desktop and terminal use the same protection controls. Choose Conference, Public, Office or Home. Customize a profile, copy its preferences or override one protection. Overview shows which settings Ubuntu is enforcing and which changes still need your attention. Closing OctoShield leaves protection in place.

**Supported targets:** Ubuntu 24.04 and 26.04 with systemd; desktop features require a normal GNOME session. Container/unit tests and a graphical smoke test do not establish live hardware protection. Complete the [hardware acceptance checklist](docs/testing.md#hardware-acceptance-checklist) on a spare installation before relying on this at an event.

This guide describes the current source tree. Published packages may have different menus until the next release.

## Choose your installation

| Distribution | What you get | Requirements on the laptop |
| --- | --- | --- |
| Downloadable `.deb` | Native OctoShield application/icon, `octoshield` CLI, precompiled monitor, and privilege helper | Matching Ubuntu release and architecture; APT resolves runtime dependencies. No compiler is required. |
| Standalone CLI | `octoshield` terminal menus and the same system controls | Bash, local systemd terminal, and compiler/build dependencies installed by the bootstrap. No GTK/libadwaita or GNOME desktop dependencies are installed. |

Read the [feature guide](docs/features.md) for the complete capability overview and [distribution guide](docs/distribution.md) for permissions, upgrades, removal, and release preparation. The package retains its native application description, developer details, icon, and AppStream metadata. An optional signed APT repository lets Ubuntu's package tools deliver future updates after you explicitly add its source; see [repository updates](docs/distribution.md#updates-through-a-signed-apt-repository).

### Subscribe to the OctoLeo APT feed

After the first VDM publication, the [OctoLeo installation page](https://get.vastdevelopmentmethod.com/assets/install.html?owner=octoleo) lists `octoshield` for Ubuntu 24.04 (`noble`) and 26.04 (`resolute`), both `amd64`. OctoVault and OctoShield share this subscription. Configure it once using the installation page or run the following from an OctoShield checkout containing the publishing workflow. The setup checks the registry key against the [fingerprint in this repository](.github/vdm-apt-fingerprint) and selects the suite for the installed OS.

```bash
sudo bash scripts/configure-vdm-apt.sh
sudo apt update
apt-cache policy octoshield
sudo apt install octoshield
```

Check that the candidate comes from `get.vastdevelopmentmethod.com` and the matching Ubuntu suite. Launch `octoshield-gtk` from your user session. Later, use `sudo apt update && sudo apt install --only-upgrade octoshield` to update, or `sudo apt remove octoshield` to remove the application. Keep the OctoLeo source if another installed package uses it.

### Desktop application and CLI: install the package

Download an installable package from the public [latest release](https://github.com/octoleo/octoshield/releases/latest). No GitHub account or source checkout is needed. Use the links below once v1.4.1 is published.

| Ubuntu / architecture | Download | Package install command for version 1.4.1 |
| --- | --- | --- |
| Ubuntu 24.04 / amd64 | [Package](https://github.com/octoleo/octoshield/releases/download/v1.4.1/octoshield_1.4.1_ubuntu24.04_amd64.deb) · [Checksums](https://github.com/octoleo/octoshield/releases/download/v1.4.1/SHA256SUMS-ubuntu24.04) | `sudo apt install ./octoshield_1.4.1_ubuntu24.04_amd64.deb` |
| Ubuntu 26.04 / amd64 | [Package](https://github.com/octoleo/octoshield/releases/download/v1.4.1/octoshield_1.4.1_ubuntu26.04_amd64.deb) · [Checksums](https://github.com/octoleo/octoshield/releases/download/v1.4.1/SHA256SUMS-ubuntu26.04) | `sudo apt install ./octoshield_1.4.1_ubuntu26.04_amd64.deb` |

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

Open **OctoShield** from GNOME's application launcher, or run `octoshield-gtk`. No reboot is required. Run it as your normal desktop user: select **Unlock** to open the system administrator dialog once, and its authenticated session lasts until the window closes. You can then refresh status and review changes without entering a password for every action. Locking the application or desktop also ends the authorization and requires another unlock. The GTK process still runs as your own user; only the fixed system-control helper receives administrator privileges. Installation starts the background status observer, but does not apply hardening, enroll USB devices, select a profile, or enable security-event collection automatically.

Open **About OctoShield → Application updates** for a manual release check. **Download Debian package** appears only for an exact matching newer build. **View releases** opens GitHub. If the check fails, the previous package link is cleared.

To upgrade an existing installation from a direct download, get the newer package for the same Ubuntu release and open it with your desktop's Debian package installer, or use the same `sudo apt install ./...deb` command. The package manager requests administrator permission and upgrades the existing `octoshield` package in place. Policies, profile settings, user preferences and recovery snapshots are retained; installation does not switch you into a new protection profile. If your desktop does not associate `.deb` files with an installer, use APT. The application offers **Check for updates**; the equivalent CLI command is `octoshield updates check`. This checks the fixed official GitHub release source on request and offers the matching download; installation remains a package-manager operation.

Version 1.2.1 fixes upgrades incorrectly blocked by background status inspection. The installer pauses that observer before acquiring its replacement lock and restores its previous running state afterward. An older package may print a failed `prerm` warning before dpkg automatically recovers using the new package's script. You do not need to uninstall first or delete a lock file. A real protection change must finish before replacement; the installer waits briefly and safely refuses if that operation is still busy. See [upgrade troubleshooting](docs/distribution.md#upgrade-troubleshooting).

Version 1.2.2 also resolves runtime contention: Apply and USB decisions wait for an existing inspection while new background readers yield. Inspections run with deadlines, and stalled observation workers are stopped automatically. The status service stays enabled, including support for temporary firewall permissions. A second protection change remains blocked while the first is applying policy or waiting for your confirmation. See [operation recovery](docs/recovery.md#operations-and-automatic-recovery).

The package also installs `/usr/bin/octoshield`:

```bash
octoshield
```

If you previously installed the standalone version, `/usr/local/bin/octoshield` may take precedence in your shell. The package leaves that installation intact and reports it. Use **`/usr/bin/octoshield`** to select the packaged CLI explicitly; the app always uses the packaged helper. See [migration and removal](docs/recovery.md#package-upgrades-coexistence-and-removal).

### Standalone CLI: source checkout

For CLI-only use, install from the public release checkout. With Git available:

```bash
git clone --branch v1.4.1 --depth 1 https://github.com/octoleo/octoshield.git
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

Conference and Public begin with restrictive discovery and service settings. Office and Home retain incoming-deny firewall protection and disabled discovery, while restoring original printing, Bluetooth and saved Wi-Fi autoconnect choices. Home is not an unprotected mode. Firewall, USB, network privacy, services and monitoring can each follow the selected global profile or another profile. Security updates, AppArmor and screen locking remain independent baseline protections.

Open **Profiles & protection** or `octoshield profile` to select a saved profile and review edits together. **Review devices** and **Review connections** show the edited profile’s saved choices in place. The assigned profile is identified separately. Use the USB devices or Connection privacy screen for live changes.

Initial USB protection requires physical device enrollment, available through **USB devices** or `octoshield apply usb` or the first profile switch. Firewall preparation offers to install UFW when missing, with a separate confirmation before policy changes. Existing 1.0.0 settings remain effective until you explicitly select a profile; they are not guessed from the last command you ran.

```bash
octoshield status
octoshield profile list
octoshield profile create workshop conference preferences
octoshield profile apply conference
octoshield profile apply office usb
```

After a successful Conference switch, the final command assigns only USB to Office. The dashboard shows that override. Profile changes require review and administrator authorization. A successful command alone does not produce a green indicator: observed policy, profile agreement, errors and cache freshness determine status. The root-owned background observer publishes sanitized summaries under `/run/octoshield/status.json`; normal-user readers receive no network passwords or raw USB serial numbers. An unavailable or stale observer is shown as unknown.

In **Profiles & protection**, choose **Edit** on a card to load all preferences together. **Save profile** stores an inactive profile. **Review and apply changes** lists the affected assignments when a profile is in use. **Advanced options** lets you remove a single override or restore a recorded Ubuntu baseline.

**Create profile** copies preferences by default and opens the new profile. Select **Also transfer permissions** only if the new profile should receive the reviewed incoming rules, connection exceptions and USB approvals. Existing deadlines stay in force. The guided terminal menu and the example above also copy preferences only. For compatibility, omitting `preferences` requests a reviewed transfer. Only unused custom profiles can be deleted. Deleting a profile also removes its remembered USB approvals and saved rules.

If a switch stops, **Switch incomplete** shows which controls were verified, failed, could not be verified or were skipped. Review the affected control, then apply the same profile again. OctoShield rechecks earlier successes and retries the remaining steps. A deliberate individual assignment or restore made in the meantime is respected. See [recovery after an incomplete switch](docs/recovery.md#profiles-overrides-and-restoration).

The individual terminal commands below save changes first. Apply just the firewall and services assignments for the Workshop profile to allow TCP port 443 from a subnet for thirty minutes and enable printing. Review each assignment because it also applies that profile’s other settings for the selected control.

```bash
octoshield profile rule-add workshop 443 tcp 192.168.1.0/24 wlan0 30
octoshield profile set workshop services.printing enabled
octoshield profile show workshop
octoshield profile apply workshop firewall
octoshield profile apply workshop services
```

Use your actual network/interface. Rules accept TCP or UDP, an IPv4/IPv6 address or CIDR, and an interface name; `any` explicitly permits any source or interface. A zero-minute duration creates a permanent allowance in UFW's saved policy. A finite duration starts its deadline when saved and requires an enabled, running status observer before application. Its runtime-only kernel rule has a UTC deadline and stops admitting new connections when that deadline arrives, even if the observer stops or OctoShield is uninstalled. Unsupported kernel time matching refuses the grant rather than creating an untimed exception. A firewall reload or reboot removes temporary permissions sooner, and expired permissions cannot reopen from UFW's saved rules at boot. Apply the profile explicitly to restore any still-unexpired permissions after reload/reboot. The observer verifies expired permissions are closed and reconciles their saved metadata; inert kernel rules remain until the next Apply or reload. Delayed reconciliation does not extend their deadline.

`ufw status` lists persisted UFW exceptions and does **not** include these runtime-only timed permissions. Use OctoShield's status and `octoshield profile show workshop` to inspect the observed state and configured deadlines; OctoShield checks the kernel rules too. Saved edits and removals take effect when the firewall profile is reapplied. Profile switching never uses `ufw reset` or deliberately disables an active firewall; it removes old exceptions before adding the destination's rules. Established connections are not forcibly terminated.

Editable settings include `network.autoconnect`, `network.discovery` and `monitor.enabled` (`true`/`false`), and `services.printing`, `services.bluetooth`, `services.ssh`, `services.discovery`, `services.samba` and `services.remote_desktop` (`enabled`/`disabled`/`baseline`). Autoconnect `true` restores the saved original choices rather than enabling every saved network. `baseline` restores the captured service state. Security baselines and USB device approvals have their own explicit controls; they are not disabled by choosing Home.

`octoshield profile restore firewall` restores the saved pre-profile firewall state; omit the control to restore available baselines for every managed area. Restoration is an explicit, reviewed change. If another administrator or application changed managed settings, OctoShield reports the conflict instead of silently overwriting it. Configuration snapshots are not a whole-system rollback. See [profile behavior and recovery](docs/recovery.md#profiles-overrides-and-restoration).

## Guided access and actionable findings

To share a local web server, open **Access & exceptions → Allow service**, choose **Web server · HTTP + HTTPS**, select the detected local network and duration, then **Review and allow access**. Both TCP ports 80 and 443 become one permission. The effective firewall profile is selected automatically. Verified live permissions remain visible alongside pending edits. Use **Edit** or **Stop sharing** on the relevant permission; no rule identifiers or network UUIDs need to be copied. Custom ports, addresses and interfaces remain available for advanced use. The equivalent terminal workflow is `octoshield access`.

Editing a timed permission keeps its original deadline unless you choose a new duration. **Cancel edit** resets the form. **Stop sharing** targets the verified live rule or group, leaving unrelated drafts unapplied. This can still work while the observer is stopped. If OctoShield cannot verify ownership or removal, review the firewall before relying on closure. Established connections can continue.

The guided operation saves, applies and verifies the whole permission together. New temporary deadlines start after confirmation, immediately before activation. A failed application attempts to restore the previous policy and reports any incomplete recovery. Unapplied profile edits and external firewall changes must be reviewed before adding another permission. Before adoption, review existing exceptions and defaults. OctoShield stops for review if the change could drop administrator restrictions. It checks the selected connection, subnet and interface again when applying the permission.

**Stop sharing when this network disconnects** is on by default for new timed permissions on a detected LAN. OctoShield asks NetworkManager which connection is active and withdraws the permission when that activation ends or can no longer be verified. Reconnecting requires a new approval. Turning the option off keeps the usual timer. Permanent and existing permissions are unchanged.

UFW matches the subnet and interface. Another network can reuse both before cleanup finishes, especially after a sudden disconnect. **Stop sharing before switching to an untrusted network.** The kernel timer still limits new connections. Select each required IPv4/IPv6 subnet explicitly. Docker-published ports follow a separate packet path.

If a previous firewall change failed, **Overview → Review change** opens **Firewall recovery**. It shows the saved outcome separately from a fresh native inspection. **Review and apply** reapplies only the selected saved firewall profile; **Restore original firewall** reviews and verifies the retained pre-profile configuration. When external changes need acceptance first, **Review external changes** displays the current evidence, updates conflict tracking after confirmation and leaves recovery pending until Apply or Restore. Your ports, network and duration stay in the form for a separate permission review. See [firewall recovery](docs/recovery.md#recover-a-failed-firewall-change) for the equivalent terminal commands and older-version guidance.

**Connection privacy** prioritizes changed settings, including offline networks. Use **Next connections** for additional entries. **Restore** reapplies the effective preference, preserving inheritance and existing exceptions. **Keep** records the reviewed Ubuntu value as an exception for that connection in the effective profile. In the low-level `connections save` command, use `restore` for Restore and `accept` for Keep. The existing `keep` argument still leaves a field unchanged. Shared configuration and added or removed connections are listed separately. If the target changes during review, refresh and check your choices.

Adjust automatic connection, local discovery or Wi-Fi MAC behavior together and select **Review changes**. The `octoshield connections` menu also lets you review changed fields together. Unchanged fields retain their values, including mixed discovery settings. Choose **Connect** for an offline network or **Reconnect** for an applicable pending change. The override belongs to the effective network profile and is retained when that profile is reapplied. Changing saved settings does not silently disconnect an active network. Unsupported active-state checks remain **Unable to verify**.

Saving **Automatic connection** updates and reads back the selected NetworkManager connection's actual preference; no reconnect is required. NetworkManager decides when an eligible saved connection activates; OctoShield does not request a reconnect. Other saved connections can change independently without blocking this focused save. OctoShield retains those unrelated differences for whole-profile checks. If Apply or Restore reports differences, use **Connection privacy → Configuration sources and comparison record → Review external changes** (`sudo octoshield connections reconcile`) to inspect and explicitly accept the current saved settings. This updates tracking only, retains the original recovery baseline, and never reconnects or applies a profile. Restoring that baseline previews the saved settings to restore and verifies the result, including edits made without adopting a profile.

**View services** opens the affected systemd unit in **Details & fixes**. Compare expected and observed states, follow the suggested action, then **Recheck this service**. The terminal equivalent is `sudo octoshield diagnostics show services`. Starting a service and granting firewall access are separate decisions.

Encryption findings distinguish confirmed root-storage encryption from unchecked home, swap or other storage. Docker findings identify actual published bindings and Compose source hints; localhost bindings do not receive the same warning as all-interface publishing. Forwarding being enabled is reported with its required role and inspection limits, rather than treated by itself as a defect. Configuration evidence stays behind the authenticated helper and is not written into the public status cache. Use `octoshield diagnostics` to read these explanations in the terminal.

For supported Compose services, **Details & fixes** offers a concrete proposal to bind published ports to localhost and recreate only the selected service. The operation runs as your normal user with your existing Docker access; it never executes project Compose files as root. Automatic repair requires Docker Engine 28 or newer, Compose 2.24.4 or newer, a single matching running service, ordinary bridge NAT, and eligible user-owned source files. Daemon configuration evidence must be readable and must not enable direct routing or disable Docker filtering. Unsupported or changed configurations receive an explanation instead of a guessed repair. Verification checks published host bindings and the recreated service configuration; it does not certify every custom routing or firewall path.

The repair writes a dedicated `.octoshield/SERVICE.local.yaml` port override in the project and retains Docker forwarding and outbound networking. **Future deployments must include this override**, using the exact command shown in the plan; omitting it can restore the original broader bindings. The original Compose files are not rewritten. **Applied configuration** (`.octoshield/SERVICE.reviewed.json`) pins the current image for this recreation and contains the resolved model. It can contain secrets. Keep it private, exclude it from reports and back up the original project separately. The permanent port override does not pin future image upgrades. Recreation retains mounted volumes but replaces unmounted changes in the container's writable layer. Inspect and verify the result before relying on it, including access from another device. Use `octoshield containers` for guided selection without copying an ID or review token.

## Desktop workflow

Select **Unlock** and authenticate with Ubuntu. Use **Cancel** to stop a pending sign-in. Open **About OctoShield** in the lower sidebar for the version, license, support and a link to application updates. The update check runs only when requested.

The sidebar collapses on narrow windows. Use **F9** to toggle it, **Ctrl+R** to refresh the current view and **Ctrl+L** to lock the app. Locking or closing the window clears private views and pending approvals. Already approved work can finish safely and active protection stays in place.

The eight destinations share the same navigation and controls.

| Page | Actions |
| --- | --- |
| Overview | Review the effective profile, overrides, last check and issues. Use **Choose profile** on first use, **Switch profile** to change it or **Check again** when status is unavailable. |
| Profiles & protection | Edit a saved profile, review changed settings together, adjust assignments under **Advanced options** or review independent Ubuntu and GNOME controls. |
| USB devices | Review pending devices, check current attachments, and forget saved approvals even when unplugged. |
| Access & exceptions | Review active and pending permissions, allow a service, stop sharing or recover a failed firewall change. |
| Connection privacy | Review changed fields, including offline connections. Save selected preferences together and connect explicitly. |
| Details & fixes | Inspect encryption, Secure Boot, Thunderbolt, forwarding and Docker bindings. Expand sources and page through findings. |
| Monitoring | Check collector health and alert counts, inspect the service log, and choose desktop notifications for this user. |
| Recovery | Check incomplete operations, review scoped restoration and open private change records under Activity. |

The desktop and CLI use the same control functions. A fixed helper validates each privileged request. Review the target and consequences before approving a change. Cancel is the default. An incomplete or changed review cannot be approved.

Longer actions show a temporary progress row. Inspections, logs, backup records and the recovery guide open in a separate result window. Select **View latest result** in the header to reopen it. Background reads leave the current page in place. On failure, expand **Technical details** to inspect private output locally. **Copy diagnostic report** copies only the application and library versions, operation category, outcome and exit code.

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

**Docker/container-published ports can bypass UFW's normal host filtering.** Use **Details & fixes** to review individual bindings and supported local-only Compose repairs. OctoShield preserves Docker's own firewall rules and required forwarding. Virtual machines, rootless runtimes, host networking and other unsupported paths retain explicit inspection limits; a UFW indicator does not certify those paths.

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

`octoshield password` calls the system's normal `passwd` interface for your current user. **Profiles & protection → Your GNOME session → Open Accounts** opens GNOME’s user settings; it does not create a separate OctoShield password. OctoShield never receives or stores your password. Changing it also changes that account's normal login password; desktop keyring/vault synchronization is outside OctoShield's scope.

## Repair after an update

When OctoShield detects an applicable retired setting, open **Recovery → Retired settings → Repair system**. You can also run `octoshield repair` from your normal local terminal. The action inspects the installed version's fixed repair catalogue, explains each applicable change, and asks for confirmation before writing. The GUI uses its existing administrator session; the CLI elevates the complete operation once. Private snapshots and the action history record completed and failed changes. Repeating repair checks the current native state again, so a completed cleanup needs no further change.

The first repair retires **Fresh administrator authentication**, which previously installed `/etc/sudoers.d/99-octoshield` with `timestamp_timeout=0`. This policy disabled reuse of recent sudo authentication across the computer. Repair removes the unchanged generated policy or restores the verified configuration it replaced, using the saved transaction history. It validates the complete sudoers configuration and preserves locally modified or unsafe files for explicit review. Existing distribution and administrator policy determines the resulting timeout.

Installing or upgrading OctoShield does not silently change native security policy. Run the reviewed repair after an update when the Recovery page reports that cleanup is available. Current repairs cover identified retired settings; they do not select a profile, apply pending profile edits, or reset unrelated system configuration. The application-session unlock and normal system password-change action remain separate. See [repair and recovery details](docs/recovery.md#repair-retired-octoshield-settings).

## USB approval

Before initial enrollment, remove **all untrusted devices**. Keep required built-in devices, trusted keyboard/mouse, hubs and dock connected. Check each connected device and its functions. On first setup for a named profile, confirm the initial set when enabling USBGuard. Then choose which devices to remember in that profile and review the resulting list. Cancelling the profile switch leaves the initial USBGuard protection in place. Have a recovery method available. Cancel if you cannot identify a device. The device set is checked again before enabling policy. Existing unmanaged USBGuard installations are left for manual review rather than overwritten. Re-running setup retains the approved rules and never automatically trusts every currently attached device again.

Unknown devices remain blocked while approval is pending. In an active, unlocked local desktop session, OctoShield offers a device review with **Allow once**, **Remember in Office** (named for the effective USB profile), or **Keep blocked**. Closing or cancelling the review grants nothing. The prompt identifies the effective USB profile, including an individual override: remembering a device in Office does not trust it in Conference. Authentication goes through the system administrator dialog if OctoShield is not already unlocked. The package starts a small user-session USB prompt agent through desktop autostart, and opening the application starts it for the current login. Automatic USB prompts can be disabled in the application without disabling USBGuard. This agent is independent of optional security-event notifications; a locked or inactive session never approves a device.

On **USB devices**, check pending decisions first. **Block** stops current access. **Forget** removes the saved approval in the effective USB profile, including an unplugged device under **Remembered devices**. A changed attachment or profile requires a fresh review. To revisit a dismissed prompt, open the device row or run `octoshield usb`.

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

`octoshield usb block "$device_id"` blocks the current attachment; `octoshield usb forget "$device_id"` also removes its remembered authorization from the active USB profile. Approval in Office does not grant approval in Conference. Switching reevaluates connected devices, expires temporary approvals and reviews devices that may disconnect. Mounted storage must be safely unmounted before a switch that would block it. Inactive profiles can be prepared with `octoshield usb enroll office` after physically reviewing every attached device. Remembered devices transfer only when you choose to include permissions and confirm the transfer. Legacy 1.0 approvals are preserved separately for explicit restoration.

CLI USB approval expires sudo's cached authentication timestamp. The GUI unlocks its fixed administrator session through PolicyKit; OctoShield never reads, stores or replays a password. The system decides which accounts qualify as administrators and presents its identity chooser when needed. Membership in the Unix `root` group is not the authorization rule. A standard user can proceed only when the system accepts an administrator's authentication. Closing and reopening the application requires a new unlock; local PolicyKit rules still govern authentication. `NOPASSWD`, custom PolicyKit rules or existing root access cannot be neutralized by an application prompt. Device fingerprints/descriptors can be spoofed. Trusted hardware, firmware, physical supervision and a locked screen remain necessary. Devices may need approval again when moved to another port.

## Security notifications

The Bash collector reads new UFW kernel blocks, recognized sudo/SSH authentication failures, and USBGuard audit decisions. A small C process accepts only fixed event categories and aggregates them; the unprivileged notifier reads root-owned counters and sends GNOME notifications. Users are not added to groups that expose all system logs, and raw device/log text is not sent to notifications.

Desktop notifications are optional for the standalone CLI. On a GNOME system, install `libnotify-bin` if `notify-send` is missing, then enable notifications for your user. The `.deb` includes it as a runtime dependency. The collector itself does not require desktop libraries.

| Observed event | Alert threshold |
| --- | --- |
| UFW block log entries | 5 within a 60-second aggregation window |
| sudo/SSH failure log entries | 5 within a 60-second aggregation window |
| USBGuard block/reject decision | 1 |

**Monitoring** shows when OctoShield last read the collector’s counters. **Service log** opens the service journal. The desktop notification preference is separate from collection.

OctoShield compares physical connections, VPNs and default routes separately from published service bindings. Restarting Docker bridges does not count as switching networks. If readings become unavailable, OctoShield compares the next verified readings with the last known network and service bindings. Two distinct readings confirm an uplink change. One alert opens all affected permissions for review. A newly broadened binding opens that service in **Details & fixes**. Alerts never switch profiles or change Traefik or firewall settings.

Each category has a five-minute cooldown. These are **log events**, not unique attacks, packets, or password attempts. UFW/journald rate limits can suppress events. Collection starts with new events; it is not a forensic history viewer. The notifier reports unavailable monitoring when the counter heartbeat becomes stale.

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

`octoshield office` offers guided firewall access, connection privacy and service startup. **Enable and start a service** unmasks, enables and starts a service. Opening a firewall port is a separate decision. Existing `office firewall` and `office network` commands use the same managed operations. Stop sharing before changing networks because another network can reuse the same address range and interface.

`octoshield desktop restore` restores only the saved GNOME settings from before first apply. System snapshots are private and are not automatically reapplied; see [docs/recovery.md](docs/recovery.md) for targeted recovery, partial failures, and USB lockout instructions.

**Recovery → Activity** lists recent private records, including unsuccessful work. The setup menu’s backups option lets you choose the record by time, action and outcome. Inspect one to see what happened. A record alone cannot restore settings. Use **Restore original settings** for the affected control. **Restore all** has a separate review.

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

# OctoShield features

The GNOME application and [standalone CLI](../README.md#choose-your-installation) use the same protection controls. **Unlock OctoShield** opens Ubuntu’s PolicyKit dialog. Locking the app or desktop, suspending, ending the session or closing the window ends administrator access and clears private views. Approved work may finish. Existing protections stay in place.

## Dashboard

Check the last observation, effective profile and individual overrides. **Choose profile** or **Switch profile** reviews firewall, USB, network privacy, services and monitoring together. If a switch stops, address the reported problem and apply the same destination again. OctoShield rechecks completed steps before retrying unfinished ones. Run `octoshield status` for a terminal summary.

**Edit profile** opens the current preferences. **Listening services → Inspect** shows each unit’s expected and observed state. After resolving a difference, choose **Recheck this service**. A changed or missing target requires a fresh review.

## Firewall

**Allow service** offers HTTP and HTTPS as one permission, SSH or custom ports. Select a network or custom scope and a duration, then choose **Allow access**. Starting the service is a separate decision. The equivalent terminal menu is `octoshield access`.

Under **Active permissions**, **Edit** preserves the deadline unless you replace it. **Stop sharing** withdraws just the verified permission. If closure is unconfirmed, inspect the rules and test a fresh connection. Existing sessions may continue. See [firewall recovery](recovery.md#recover-a-failed-firewall-change) for failed changes.

New timed LAN permissions default to **Stop sharing when this network disconnects**. A reconnect or NetworkManager restart requires fresh approval. **Stop sharing before switching networks.** Another network can reuse the subnet and interface before cleanup completes.

Timed grants require a running, enabled observer. The kernel enforces the UTC deadline independently. Reloading UFW or rebooting may end access early. Only explicit application can restore an unexpired grant at its original deadline. Check runtime permissions in OctoShield because `ufw status` omits them.

## Devices

Before **Set up**, remove unfamiliar USB hardware, retain trusted input devices and hubs, and arrange a recovery route. Review the physical devices for the named profile. Unknown attachments remain blocked pending approval.

- **Allow** opens a decision for a blocked device. **Allow once** expires on disconnect, USBGuard restart or a USB profile switch. **Keep blocked** grants nothing.
- **Remember** saves the device and port for the effective USB profile. A changed attachment or profile requires another review. Check the hardware because descriptors can be imitated.
- **Block now** stops current access. **Forget** removes the approval in this profile, including for an unplugged device. Safely unmount storage first.

The packaged prompt agent can ask while the window is closed. Disabling **Ask when a new device is connected** leaves enforcement in place. Review dismissed devices here or with `octoshield usb`.

## Connections

Select a saved network, then **Edit**. Set automatic connection, local discovery or the Wi-Fi MAC address. Choose **Save changes** to review the selected edits or **Cancel** to discard them. Unedited mixed settings stay intact. The terminal menu is `octoshield connections`.

The Dashboard opens a flagged connection without connecting to it or discarding an edit. Look for **Review** in the list for other affected networks. **Restore** keeps the profile preference. **Keep** creates an exception. [Review external changes](recovery.md#network-profiles) separately when the saved value already matches.

Automatic connection needs no reconnect. Use **Connect** for an offline network or **Reconnect** to activate a pending change. DNS discovery may remain unverified even when NetworkManager has applied the settings.

## Monitoring

Check collector health, alert counts and **Service log**. If the collector changed externally, inspect its current state and confirm **Enable** or **Disable**. For managed monitoring, this updates only the assigned profile’s collector setting and retains the recovery baseline. Desktop notifications are a separate user preference.

Network alerts open affected permissions. A broadened Docker binding opens that service for review. Alerts leave routing, profiles and firewall rules untouched. Counts alone cannot establish a compromise.

## Activity

Inspect incomplete operations and private records. A record alone cannot restore settings. Review **Restore original settings** for one control or **Restore all** for managed protections. **Retired settings** appears when an earlier policy needs attention. Read the [recovery guide](recovery.md) before changes that could affect access.

## Settings

Edit Conference, Public, Office, Home or a custom profile. **Save profile** stores inactive preferences. **Save and apply** reviews only changed controls using that profile. **Services → Bluetooth service** controls the system service. Use Ubuntu’s Bluetooth settings to pair devices.

**Create profile** copies preferences by default. **Also copy permissions** includes eligible firewall rules, connection exceptions and USB approvals. Timed rules retain their deadlines. Permissions tied to the current network activation stay with the original profile. **Advanced options** assigns individual controls.

Ubuntu updates, AppArmor and **GNOME session** settings apply independently of profile switches. Review idle locking, media handling and desktop sharing here. Restore GNOME preferences from the user’s private baseline. **Open Accounts** opens Ubuntu’s password controls.

### System checks

Choose **Review** beside a check to open **Inspection**. Review Secure Boot, Thunderbolt and USB4, storage encryption, forwarding and Docker ports. Root, home and swap can have different coverage. Firmware and storage inspection makes no changes.

Docker forwarding can bypass host input rules. For supported Compose services, review a localhost-only plan using your existing Docker permissions. Back up unmounted changes before recreation. Include the generated override in future deployments and keep **Applied configuration** private because it can contain secrets. Use `octoshield diagnostics` or `octoshield containers` in a terminal.

Use **About OctoShield → Application updates** for a manual release check. Ubuntu’s package manager installs matching updates. See the [hardware acceptance checklist](testing.md#hardware-acceptance-checklist) before relying on protection.

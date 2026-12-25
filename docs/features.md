# OctoShield features

The GNOME application and [standalone CLI](../README.md#choose-your-installation) use the same protection controls. **Unlock OctoShield** opens Ubuntu’s PolicyKit dialog. Locking the app or desktop, suspending, ending the session or closing the window ends administrator access and clears private views. Approved work may finish. Existing protections stay in place.

## Dashboard

Check the last observation and effective profile for firewall, USB protection, network privacy and sharing services. Review the assignments before choosing a profile. An unfinished switch stays visible separately. Retry it to recheck completed steps and finish outstanding work. Use `octoshield status` for the terminal summary.

Open the affected row for a specific change or inspection. **Sharing services** shows expected and observed unit states. After resolving a difference, choose **Recheck this service**.

## Firewall

**Add firewall rule…** offers HTTP and HTTPS as one permission, SSH or custom ports. Select the scope and duration, then choose **Review rule…** and confirm with **Apply change**. Starting the service is a separate decision. The equivalent terminal menu is `octoshield access`.

**Edit** updates one permission and preserves the deadline unless you replace it. **Stop sharing** withdraws that permission’s verified rules. A saved permission may be inactive. If closure is unconfirmed, inspect the rules and test a fresh connection. Existing sessions may continue. See [firewall recovery](recovery.md#recover-a-failed-firewall-change).

New timed LAN permissions default to **Stop sharing when this network disconnects**. A reconnect or NetworkManager restart requires fresh approval. **Stop sharing before switching networks.** Another network can reuse the subnet and interface before cleanup completes.

Timed grants require a running, enabled observer. The kernel enforces the UTC deadline independently. Reloading UFW or rebooting may end access early. Only explicit application can restore an unexpired grant at its original deadline. Check runtime permissions in OctoShield because `ufw status` omits them.

## Devices

On first use, choose **Set up**. Remove unfamiliar hardware, retain trusted input devices and hubs, and arrange a recovery route. Review each physical device. Unknown attachments remain blocked pending approval.

- **Allow once** expires on disconnect, USBGuard restart or a USB profile switch. **Keep blocked** grants nothing.
- **Remember** saves the device and port for the effective USB profile. A changed attachment or profile requires another review. Check the hardware because descriptors can be imitated.
- **Block now** ends current access. **Allow now** resumes a remembered device. **Forget** removes that approval in this profile, even while unplugged. Safely unmount connected storage first.

The packaged prompt agent can ask while the window is closed. Disabling **Ask when a new device is connected** leaves enforcement in place. Review dismissed devices here or with `octoshield usb`.

## Activity

Review changes, failures and optional event counts. A log entry alone cannot restore settings. Use **Restore original settings** for one control or **Restore all** for managed protections. **Retired settings** appears when an earlier policy needs attention. Read [recovery](recovery.md) before changes that could affect access.

## Settings

Edit Conference, Public, Office, Home or a custom profile. **Save profile** stores inactive preferences. **Save and apply** reviews only changed controls using that profile. **Services → Bluetooth service** controls the system service. Use Ubuntu’s Bluetooth settings to pair devices.

**Create profile** copies preferences by default. **Also copy permissions** includes eligible firewall rules, connection exceptions and USB approvals. Timed rules retain their deadlines. Permissions tied to the current network activation stay with the original profile. **Advanced options** assigns individual controls.

### Connections

Open network privacy for the effective profile or run `octoshield connections`. Choose a saved network, including an offline one. Apply the profile preference or keep a supported exception for that network. [Review external changes](recovery.md#network-profiles) separately. A shared default applies across connections.

Saving only changes the selected fields. Use Ubuntu to connect, reconnect, rename or forget networks. Automatic connection needs no reconnect. A private Wi-Fi address can be pending until reconnection. Some resolvers cannot report effective local discovery.

### Monitoring

Enable or disable optional event collection separately from desktop notifications. Profile switches leave it alone. A network alert opens affected permissions and a broader Docker binding opens the service for review. Counts alone cannot establish a compromise.

### Ubuntu settings

Ubuntu updates, AppArmor and **GNOME session** settings apply independently of profile switches. Review idle locking, media handling and desktop sharing here. **Open Accounts** opens Ubuntu’s password controls.

### System checks

Choose **Review** beside a check to open **Inspection**. Review Secure Boot, Thunderbolt and USB4, storage encryption, forwarding and Docker ports. Root, home and swap can have different coverage. Firmware and storage inspection makes no changes.

Docker forwarding can bypass host input rules. For supported Compose services, review a localhost-only plan using your existing Docker permissions. Back up unmounted changes before recreation. Include the generated override in future deployments and keep **Applied configuration** private because it can contain secrets. Use `octoshield diagnostics` or `octoshield containers` in a terminal.

Use **About OctoShield → Application updates** for a manual release check. Ubuntu’s package manager installs matching updates. See the [hardware acceptance checklist](testing.md#hardware-acceptance-checklist) before relying on protection.

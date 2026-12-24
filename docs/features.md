# OctoShield features

OctoShield manages Ubuntu laptop protection through a native GNOME app and a standalone terminal interface. Both use the same Bash controls. The terminal installation needs no GTK libraries. See the [installation guide](../README.md#choose-your-installation) for Ubuntu 24.04 and 26.04 with systemd.

## Start with Overview

Check the effective profile and the last observation. A saved preference can differ from the settings Ubuntu is enforcing. OctoShield shows pending edits, stale or unavailable evidence and failed operations separately. Open a finding to review the affected area. Run `octoshield status` for a terminal summary.

**Unlock** uses Ubuntu’s PolicyKit dialog. One administrator session can handle several reviewed changes. OctoShield never asks for the password itself. Locking the app or desktop, suspending, ending the login session or closing the app ends access and clears private views. A previously approved change may finish. Active protections remain in place. Terminal commands retain their own authentication.

## Profiles & protection

Conference, Public, Office and Home are editable. Conference and Public start with more services disabled. Office and Home retain incoming-deny firewall protection and disabled discovery while returning printing, Bluetooth and saved Wi-Fi autoconnect to their original settings.

- **Edit** opens the chosen profile. **Review devices** and **Review connections** show the saved choices for that profile without switching. Review changed settings together. Saving an inactive profile stores its preferences. For a profile in use, only changed protections assigned to it are applied.
- **Create profile** copies preferences by default. **Also transfer permissions** includes reviewed incoming rules, connection overrides and USB approvals. Timed access keeps its deadline.
- A global switch covers the firewall, USB, network privacy, services and monitoring. Use **Advanced options** to assign an individual protection to another profile. OctoShield never switches profiles based on a network name.
- **Switch incomplete** shows what succeeded and what still needs attention. Resolve the cause and select the same destination to recheck completed steps and retry unfinished ones.

Ubuntu security updates, AppArmor and GNOME settings are independent of profile switches. Review five-minute idle locking, immediate locking on screen blanking, media automount and autorun, and available desktop sharing controls under **Your GNOME session**. Restore those settings together from the user’s private baseline. **Open Accounts** uses GNOME’s own password controls.

## USB devices

On first setup, review the physical devices and approve membership once per device for the named profile. Identifying a device alone grants no access. Keep trusted input devices and essential hubs available, remove unfamiliar devices and have a recovery route. USBGuard keeps unknown attachments blocked pending review.

**Allow once** ends on disconnect, USBGuard restart or a USB profile switch. **Remember** authorizes a reviewed device and port for the effective USB profile. **Keep blocked** is the default. A changed device or profile invalidates the review. A network change alone never transfers an approval.

**Block** stops current access. **Forget** removes the saved approval, even when the device is unplugged. Other profiles retain their choices. Switching reevaluates attached devices. Safely unmount affected storage first. USB identities can be imitated, so check the physical device.

The packaged prompt agent can offer a review while the window is closed. Turning off automatic prompts leaves enforcement in place. Open **USB devices** to review dismissed attachments later.

## Access & exceptions

Verified permissions appear first, with their service, addresses, interface, profile and expiry. **Allow service** groups HTTP and HTTPS, or accepts SSH or custom ports. Choose who can connect and for how long. **Edit** keeps the existing deadline unless you replace it. **Stop sharing** withdraws just that permission, even with unrelated drafts, when ownership and removal can be verified. **Closure unconfirmed** requires further inspection.

**Stop sharing when this network disconnects** is selected by default for new timed permissions on a detected LAN. The app can be closed. The existing status service checks again if a network event is missed. A reconnect or NetworkManager restart requires fresh approval. For timer-only access, clear the option. Permanent permissions are unchanged.

**Stop sharing before switching networks.** UFW matches the subnet and interface, which another network can reuse before cleanup completes. The timer remains in force. **Enable and start a service** unmasks, enables and starts that service independently of opening the firewall.

A guided timed grant starts on approval and requires a running, enabled observer. The kernel enforces the UTC deadline independently. UFW reload or reboot may end access early. Only explicit application can restore an unexpired grant at its original deadline. Permanent rules persist in UFW. Check runtime permissions in OctoShield because `ufw status` omits them. Withdrawal and expiry affect new connections. Established sessions may continue.

## Connection privacy

Start with changed settings, including those on offline networks. Compare the profile preference, Ubuntu’s saved value and available active evidence. Use **Next connections** to inspect later entries. **Restore** reapplies the expected value and preserves inheritance or a deliberate override. **Keep** saves the current setting as an override for that connection in the effective profile. Reviewing external changes separately updates only the comparison record.

Review edits to automatic connection, local discovery and Wi-Fi MAC behavior together. Unedited mixed or unknown values stay unchanged. Automatic connection needs no reconnect. Choose **Connect** or **Reconnect** explicitly for activation. Unavailable DNS evidence leaves verification unresolved. The terminal workflows are `octoshield access` and `octoshield connections`.

## Details & fixes

**View services** shows the affected unit, expected setting and current state. After resolving the difference, use **Recheck this service**. If the target changed or disappeared, review the list again.

Inspect Secure Boot, Thunderbolt and USB4, encryption, forwarding and published container ports. Expand configuration sources and move through pages of findings. Root storage, home and swap can have different encryption coverage. Firmware and storage inspection makes no changes.

Docker forwarding can bypass host input rules. A published binding alone cannot prove external reachability. Supported Compose projects offer a localhost-only plan with current and proposed bindings. Review which clients will lose access and back up unmounted changes before recreating the service. Mounted volumes remain. OctoShield uses your existing Docker permissions, rechecks the plan and verifies the resulting bindings.

Include the generated override in future deployments. **Applied configuration** is a private, resolved model that can contain secrets. Keep it out of reports and back up the original project separately. Unsupported launchers, host networking and uncertain sources require manual review. Use `octoshield diagnostics` to inspect and `octoshield containers` to review eligible services.

## Monitoring

The collector reports firewall, authentication and USB alert counts with their observation time. **Service log** opens the journal. Enable desktop notifications separately for your user. Counts alone cannot establish a compromise.

Uplink monitoring compares physical connections, relevant VPNs and default routes independently of Docker bridge churn. After a read outage, each check resumes from its own last verified observation. One network alert opens all affected permissions for review. Broader published bindings lead to the affected service. Alerts leave profiles, Traefik and firewall rules untouched.

## Recovery and application updates

**Recovery** shows incomplete operations and offers scoped restoration from original settings. **Activity** lists private action records. A record can explain a failure even when no safe baseline exists. Review **Restore all** separately. **Repair system** appears for applicable retired settings, including the former sudo timeout. Review the [recovery guide](recovery.md) before making changes that could affect access.

Use **About OctoShield → Application updates** for a manual check. Only an exact matching newer official package gets a download link. Ubuntu’s installer handles authentication and replacement. Installation and upgrade retain saved choices and do not enroll devices or select a new profile. An optional [signed APT repository](distribution.md#updates-through-a-signed-apt-repository) is also available.

Protection depends on the actual laptop, connected devices and network paths. Use the [hardware acceptance checklist](testing.md#hardware-acceptance-checklist) on a recoverable system before relying on the results.

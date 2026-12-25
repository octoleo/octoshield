# Guided access and actionable diagnostics

**Firewall** manages incoming permissions. Profiles hold network privacy preferences and exceptions. Open service inspection through **Dashboard → Sharing services** and other checks through **Settings → System checks**.

## Implementation scope

Keep saved policy, observed state and pending edits separate. Configuration sources, device paths, network names and container identities stay out of public status. Reports describe uncertainty and scope, including separate encryption coverage for root, home and swap. A published binding or enabled forwarding alone cannot establish external reachability.

## Shared command surface

The helper and terminal share `access list/allow/update/revoke/recover/restore/reconcile`, `connections list/set/save/connect/reconnect/reconcile` and `diagnostics show TOPIC [OFFSET]`. Use `octoshield access`, `octoshield connections` or `octoshield diagnostics` for guided selection. Menus wait without retaining a mutation lock.

Continue an authenticated `connections list` with `connections list FROM_UUID` using its `next_cursor`. An empty cursor ends the list. Each diagnostic page returns up to 20 findings. Follow `next_offset` when present.

Docker `containers plan/localize` runs through the normal-user adapter. A supported Compose repair requires a reviewed token, matching live/source configuration and eligible project files. It generates a dedicated localhost override and recreates only the selected service. **Applied configuration** is a private snapshot of the resolved model used for this operation. It may contain secrets. Keep it out of reports. Restore the original project from its own backup. Nondefault resource policies and custom endpoint settings require manual review. Recreation retains mounted volumes but replaces the container writable layer. The generated override must be included in future deployment commands; it is not an invisible change to the original source.

## Reviewing the selected network

The LAN selector reads active links independently of saved network pages. OctoShield rechecks the NetworkManager UUID, interface and subnet before applying. Timed LAN grants offer **Stop sharing when this network disconnects**. Use `N+disconnect` for 1–10080 minutes with a detected `interface@UUID`. Editing with `keep` preserves the deadline and activation on the same subnet and interface.

UFW checks the selected subnet and interface. Automatic withdrawal may take time after a sudden disconnect. Use **Stop sharing** before switching networks. Firewall permissions never start a service. The terminal’s `octoshield office` menu offers separate startup for supported units.

Network privacy edits are bound to a saved UUID, effective profile and observed values. Adding, deleting or renaming a connection alone requires no review. Saving writes only changed fields and checks the result. A stale or missing target cannot redirect a save. Shared defaults are reviewed separately.

A connection exception takes priority. A restrictive profile turns off Wi-Fi autoconnect. An unrestricted profile leaves Ubuntu’s choice alone unless a verified earlier choice can be restored on Apply. Missing history never implies that an unfamiliar connection should join automatically.

A stable private Wi-Fi address applies while connected. Scan randomization is separate. Local discovery controls NetworkManager’s mDNS and LLMNR preferences. The resolver may report different live values or provide no evidence. Review Avahi and firewall permissions separately. Saving a choice never reconnects a link.

## Firewall failure and recovery

**Firewall → Add firewall rule…** opens the editor. **Review rule…** shows the target, ports and lifetime before confirmation. Edits keep the deadline by default (`access update` accepts `keep`). Routine changes affect one group and verify both address families and remaining rules. **Stop sharing** works independently of pending drafts or a stopped observer. First adoption, profile switching and restoration can require a wider reviewed change.

Permanent permissions use native UFW port lists. A group of up to 32 ports stays one permission in OctoShield, with at most 15 ports in each UFW rule. Earlier individual rules remain editable and removable. Timed permissions stay in the kernel and retain their deadlines.

**Firewall recovery** offers actions supported by current evidence. It keeps failed results separate from current observations and preserves the pending form. If first adoption fails, OctoShield attempts to withdraw the verified grant before asking to restore the original firewall. Failed verification leaves closure unconfirmed. When forwarding is off, UFW can report `disabled (routed)`. Verification checks configured defaults and both IPv4 and IPv6 input paths.

`access recover PROFILE` reviews and reapplies only the explicitly selected
firewall profile. `access restore` reviews restoration of the retained original
firewall configuration and verifies the result before releasing its recovery
baseline. Neither operation applies other profile controls or a pending form.

Native drift or an interruption before state recording requires explicit
review. `access reconcile PROFILE` displays bounded, escaped native evidence,
rechecks it after confirmation and accepts only the reviewed current state for
future conflict checks. It retains the original baseline and selected policy,
does not change firewall rules, and leaves a pending result requiring a separate
Apply or Restore. Unrecognized hooks or unsafe recovery data remain blocked.
No action clears a failure merely to enable a permission button.

## Uplink and exposure alerts

A change to a physical link, VPN or default route requires a second fresh
observation. Only affected permissions trigger a review. Ignore bridge churn.
A failed read leaves the current result unknown. Keep the last verified
uplink and publication comparisons independently. Establish baselines quietly.

Track up to 128 recent service bindings across absences. Restarting a Compose
service with the same scope stays quiet. A narrower binding updates the comparison.
A wider binding merits review. External reachability depends on the network
and filtering beyond the published port.

The notifier groups affected permissions into one review using opaque keys.
A published service alert carries its own key. The desktop requests fresh
private evidence after unlock and retains the selected target on refresh.
A missing target cannot authorize a replacement. Reviewing an alert never changes
routing, firewall rules or a running container.

## System services

The same service groups and policy checks drive preflight, application,
verification and the authenticated unit list. Show differences first. Bind a
unit recheck to the assignment, unit and expected policy. Read the current
state again and report a missing target. Inspection never starts a unit or
opens a port.

## Validation

See [testing](testing.md) for mocked controls, native display checks and disposable UFW integration on both supported Ubuntu releases. Live checks must additionally verify LAN-only HTTP/HTTPS from another device, blocked unintended ingress, revocation, reconnect behavior and continued local and outbound container access.

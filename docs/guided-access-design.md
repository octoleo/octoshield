# Guided access and actionable diagnostics

The native app and terminal use the same controls. **Firewall** manages incoming permissions. **Connections** edits one saved network at a time. **Inspection** opens from **Settings → System checks** or **Dashboard → Listening services → Inspect**.

## Implementation scope

Keep saved policy, observed state and pending edits separate. Configuration sources, device paths, network names and container identities stay out of public status. Reports describe uncertainty and scope, including separate encryption coverage for root, home and swap. A published binding or enabled forwarding alone cannot establish external reachability.

## Shared command surface

The GUI helper and explicit terminal subcommands share `access list/allow/update/revoke/recover/restore/reconcile`, `connections list/set/save/connect/reconnect/reconcile`, and `diagnostics show TOPIC [OFFSET]`. Continue an authenticated `connections list` with `connections list FROM_UUID` using its `next_cursor` as the first UUID to inspect. An empty cursor ends the list. Pages keep each saved entry and its differences together. Restrict the previous inventory to the same range before comparing it so another page cannot look like deleted records. Each diagnostic page returns up to 20 findings within the response limit. Follow `next_offset` when present. Calling `octoshield access`, `octoshield connections` or `octoshield diagnostics` without arguments opens a guided terminal selection. Menus wait without retaining a mutation lock. The office menu delegates to these workflows; legacy command forms remain supported through the managed backend.

Docker `containers plan/localize` runs through the normal-user adapter. A supported Compose repair requires a reviewed token, matching live/source configuration and eligible project files. It generates a dedicated localhost override and recreates only the selected service. **Applied configuration** is a private snapshot of the resolved model used for this operation. It may contain secrets. Keep it out of reports. Restore the original project from its own backup. Nondefault resource policies and custom endpoint settings require manual review. Recreation retains mounted volumes but replaces the container writable layer. The generated override must be included in future deployment commands; it is not an invisible change to the original source.

## Reviewing the selected network

A detected LAN selection includes the NetworkManager UUID, interface and subnet. OctoShield checks the selection again before applying it. Timed LAN grants offer **Stop sharing when this network disconnects**. The terminal uses the same option. The backend accepts `N+disconnect` for 1–10080 minutes with a detected `interface@UUID`. A plain duration keeps the existing behaviour. Editing with `keep` preserves the original deadline and activation on the same subnet and interface.

UFW checks the selected subnet and interface. Automatic withdrawal may take time after a sudden disconnect. Use **Stop sharing** before switching networks. Firewall permissions never start a service. The terminal’s `octoshield office` menu offers separate startup for supported units.

**Connections** lists connected entries first within each page. **Edit** binds the draft to the UUID, effective profile and observed settings. **Save changes** confirms the changed fields and verifies the saved values. **Cancel** releases the selection. A stale or missing target cannot redirect a save.

Selected differences offer **Restore** to reapply the effective value or **Keep** to save the reviewed value as a profile exception. Neither reconnects the link. An unavailable resolver check leaves DNS discovery unverified. Inventory changes require separate review to update the comparison record.

## Firewall failure and recovery

**Firewall → Allow service** opens the form above active permissions. Adding or editing requires a ready profile. Editing keeps the deadline by default. The CLI accepts `keep` for `access update`. **Stop sharing** independently checks the assigned profile, last applied policy and both native rule families. It withdraws only the selected group and verifies the remaining permissions, including when drafts are pending or the observer is stopped.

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

Compare relevant physical connections, VPNs and default routes in a stable order.
Confirm a changed uplink on the next fresh observation. Ignore bridge churn and
treat a failed read as unknown. Retain the last verified readings for uplinks
and published services independently, including across a full read outage.
Establish each first baseline quietly.
Remember up to 128 services across brief absences of up to three minutes so
routine recreation can retain its previous scope. A narrower binding updates the
comparison immediately.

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

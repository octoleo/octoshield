# Guided access and actionable diagnostics

OctoShield should explain an observed condition, identify its scope and configuration source, and offer a reviewed action that preserves unrelated protections. The native GTK application and terminal commands use the same Bash controls and fixed helper API.

## Implementation scope

- Provide a service-oriented firewall workflow with HTTP/HTTPS presets, detected physical networks, grouped permissions, immediate verified application and revocation, and the effective firewall profile selected by default.
- Keep saved policy, live policy, temporary deadlines, cancellation, failure and recovery distinct. Route legacy office firewall changes through the profile engine.
- Present named network connections with narrow privacy overrides, explicit reconnect actions, and separate saved and active verification.
- Report confirmed root-storage encryption positively without claiming every volume is encrypted. Keep incomplete inspection separate from a detected problem.
- Inspect Docker bindings, forwarding paths and configuration sources through authenticated details. Preserve container forwarding and outbound networking. Do not describe uninspected virtual machines as verified.
- Offer bounded local-only Docker configuration guidance and reviewed repairs for supported configurations; never execute arbitrary Compose configuration with administrator privileges.
- Keep device paths, connection names, container identity and configuration locations out of the public status cache.

## Shared command surface

The GUI helper and explicit terminal subcommands share `access list/allow/update/revoke/recover/restore/reconcile`, `connections list/set/save/connect/reconnect/reconcile`, and `diagnostics show TOPIC [OFFSET]`. Continue an authenticated `connections list` with `connections list FROM_UUID` using its `next_cursor` as the first UUID to inspect. An empty cursor ends the list. Pages keep each saved entry and its differences together. Restrict the previous inventory to the same range before comparing it so another page cannot look like deleted records. Each diagnostic page returns up to 20 findings within the response limit. Follow `next_offset` when present. Calling `octoshield access`, `octoshield connections` or `octoshield diagnostics` without arguments opens a guided terminal selection. Menus wait without retaining a mutation lock. The office menu delegates to these workflows; legacy command forms remain supported through the managed backend.

Docker `containers plan/localize` runs through the normal-user adapter. A supported Compose repair requires a reviewed token, matching live/source configuration and eligible project files. It generates a dedicated localhost override and recreates only the selected service. **Applied configuration** is a private snapshot of the resolved model used for this operation. It may contain secrets. Keep it out of reports. Restore the original project from its own backup. Nondefault resource policies and custom endpoint settings require manual review. Recreation retains mounted volumes but replaces the container writable layer. The generated override must be included in future deployment commands; it is not an invisible change to the original source.

## Reviewing the selected network

A detected LAN selection includes the NetworkManager UUID, interface and subnet. OctoShield checks the selection again before applying it. Timed LAN grants offer **Stop sharing when this network disconnects**. The terminal uses the same option. The backend accepts `N+disconnect` for 1–10080 minutes with a detected `interface@UUID`. A plain duration keeps the existing behaviour. Editing with `keep` preserves the original deadline and activation on the same subnet and interface.

UFW checks the selected subnet and interface. Automatic withdrawal may take time after a sudden disconnect. Use **Stop sharing** before switching networks. **Enable and start** changes a service independently of its firewall permission.

Connection privacy compares the recorded and expected preferences with NetworkManager, including offline entries. A reviewed save binds the profile and observed target to the selected UUID and submits only changed fields. Reconciliation updates the comparison record. **Restore** writes the effective value back to Ubuntu while retaining the original inheritance or override. **Keep** records the reviewed external value as an override after verification. Neither reconnects the link. Discovery verification on an active link is independent of drift in another saved connection.

## Firewall failure and recovery

A failed profile result is a persistent operation outcome, not evidence that a
process still holds the change lock. Access inspection must show that history
alongside a fresh native observation. UFW reports `disabled (routed)` when IP
forwarding is disabled; that valid display must not be mistaken for a failed
deny-forwarding configuration. Verification checks the configured defaults and
the actual IPv4 and IPv6 input paths and permissions.

Access & exceptions lists verified permissions first. It separates pending
edits from the review form and shows recovery when relevant. It identifies the selected saved profile, the recorded
assignment, the previous result and a concrete recovery action. Allow and update
require the selected profile to be ready. Pending edits and a stopped status
observer do not hide verified live permissions. **Stop sharing** uses a separate check
of the assigned profile, its last applied policy and both native rule families.
It removes only the selected group, preserves unrelated drafts and deadlines,
and verifies remaining rules. A failed check leaves closure unconfirmed.
If first adoption fails, OctoShield attempts to withdraw the verified new
grant before requesting separate consent to restore the original firewall.
Editing a temporary grant keeps its original deadline by default. The CLI
accepts `keep` in place of minutes for `access update` only. A failed
dashboard indicator links directly to this recovery section. Inspection and
recovery preserve the pending permission for a separate review afterward.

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

Backend tests mock native changes and cover grouped access, cancellation, partial failures, expiry, revocation, profile consistency, network discovery, privacy overrides, encryption topology and Docker binding classification. Native tests cover effective profile selection, friendly inventories, direct finding actions and meaningful status labels. Run lint, backend tests, native builds/tests, display smoke tests and sanitizers.

Live hardware acceptance must additionally verify LAN-only HTTP/HTTPS from another device, blocked unintended ingress, immediate revocation, reconnect behavior, and continued local and outbound container access. Automated fixtures alone do not establish host protection.

Required native firewall integration uses real UFW, IPv4/IPv6 rules and TCP
connections inside disposable network and mount namespaces on both supported
Ubuntu releases. It covers forwarding-disabled hosts, scoped grouped web
permissions, reload and revocation, failed application, reviewed recovery,
external drift, and restoration of active and inactive original baselines.

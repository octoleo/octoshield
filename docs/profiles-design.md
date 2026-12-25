# OctoShield profiles

The desktop and terminal share one set of profile controls. The [feature guide](features.md) describes the user workflow.

## Profiles and overrides

Conference, Public, Office, and Home are editable presets. Home retains a
protective baseline. Administrators can copy and delete custom profiles.
A switch reviews firewall, USB protection, network privacy and sharing services.
It shows individual assignments that would be replaced. A preview never enrolls
USB devices. Complete setup in **Devices** before retrying if required.
Optional monitoring, security updates, AppArmor and screen locking are independent.

Profiles are root-owned JSON data beneath `/var/lib/octoshield`. The helper
validates the document and treats its contents as data. Mutation uses the existing operation lock,
administrator authorization, change previews, and private transaction records.
Existing 1.0 policies remain in place until an administrator chooses a change.

### Editing and copying

**Settings → Profiles** and the terminal editor use the same preferences. Review permissions, devices and network exceptions in the relevant profile. **Bluetooth service** controls the system daemon. Pair devices in Ubuntu’s Bluetooth settings.

**Save profile** stores inactive preferences. **Save and apply** reviews changed controls already assigned to that profile. Failed application can leave preferences pending. The explicit `profile set` and `profile rule-add` commands save without applying.

Guided creation copies preferences by default. **Also copy permissions** includes eligible firewall rules with original deadlines, connection overrides and remembered USB approvals. For compatibility, `profile create NAME SOURCE` requests this transfer. Append `preferences` to exclude permissions.

### Interrupted switches

The global profile is the requested destination. Each control keeps its last
verified assignment until the native adapter confirms the change. During a
global switch an optional `switch` map in the existing schema 1 document
records each step as skipped, applying, verified, failed or unverified. A
skipped step retains its earlier operation result and recovery history.
The backend derives a single switch state from the request, assignments,
results and outstanding steps. Dashboard, profile cards, the editor and
`octoshield status` show the incomplete switch separately from explicit overrides. A refresh alone cannot dismiss it.

Applying the same destination again rechecks completed steps, then reviews
only the unfinished work. A completed step that can no longer be verified
requires individual review before continuing. A later explicit assignment to
another profile or restoration of an individual control removes it from this
retry. A new switch reviews all four controls. Older interrupted switches retain
their recorded steps. Once all steps are resolved, the temporary map is removed.

## Enforcement and recovery

UFW denies unsolicited incoming and routed traffic across IPv4 and IPv6 while
preserving outgoing connections. Profiles contain scoped port, protocol,
source and interface exceptions, with optional expiration. Routine edits change
only the reviewed permission. First adoption, policy switches and restoration
can require broader work. Switching narrows existing allowances before adding
new ones, without resetting or disabling the firewall. Original settings remain
available for reviewed restoration.

Only permanent allowances enter UFW’s saved policy. Timed permissions require
an enabled, running observer and kernel time matching. They use the IPv4 or
IPv6 UFW user chains with an inclusive UTC `--datestop` one second before
the saved deadline. New access ends at the deadline even if the observer or
application is absent. Established sessions may continue. The observer verifies expiry
and cleans up expired permissions under the operation lock without rebuilding
permanent rules. Reload or reboot can withdraw grants sooner. Expired access
cannot reopen from disk.
Reactivating a still-unexpired grant requires explicit Apply. Native `ufw status`
omits runtime permissions. OctoShield verifies kernel rules and their deadlines.

A timed LAN group with disconnect cleanup stores one activation fingerprint
across its rules. This combines the NetworkManager service invocation, active
connection path, saved UUID and interface. Reusing the same subnet or reconnecting
to the same saved network cannot renew the permission. A profile copy omits it.
NetworkManager events and the existing observer check current activations. Under
the operation lock, OctoShield withdraws only ended or unverifiable grants using
the same verification as **Stop sharing**. It never applies pending profile edits
from a network event. This is early cleanup, subject to delays. The kernel timer
remains the independent deadline.

USB approvals belong to the effective USB profile. Temporary approvals expire
on disconnect, daemon restart, or profile switch. Already connected devices
are reevaluated when switching. Unknown devices remain blocked while approval
is pending. Enrollment and changes affecting input, storage, or docks require
explicit review and safe recovery handling.

The optional collector is managed in **Settings**. Confirm a change there to replace an externally changed service state. Existing monitoring assignments and their recovery baselines are retained. A new profile switch leaves collection alone.

## Status and interfaces

A root-owned background observer publishes a bounded, sanitized status
snapshot in `/run/octoshield/status.json`. Reading it does not require
administrator authentication. The GUI and CLI distinguish active, inactive,
partial, unknown, and unsupported states and identify stale observations.
Actual OS state determines status, rather than successful command exit alone.

**Settings → System checks** opens hardware, storage and network inspection. **Dashboard → Sharing services** uses the same view for service units.

The broker passes validated prompt and result identifiers alongside display
text. Device labels and translated messages cannot select an approval action
or declare a save successful. Locking clears private selections and rejects
pending approval requests.

## Packaging and updates

The package retains the `octoshield` identity. Installing or upgrading it
preserves host policies and never applies a profile by itself. Check official
releases manually from **About OctoShield → Application updates** or use
`octoshield updates check`. Ubuntu’s package manager authenticates installation.
See [packaging](packaging.md) for the upgrade matrix.

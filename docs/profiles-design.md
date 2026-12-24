# OctoShield profiles

The desktop and terminal share one set of profile controls. The [feature guide](features.md) describes the user workflow.

## Profiles and overrides

Conference, Public, Office, and Home are editable presets. Home retains a
protective baseline. Administrators can copy and delete custom profiles.
A global switch applies firewall, USB, network, services, and monitoring
settings. Selecting a different profile for one control creates an explicit
override. An incomplete switch must never be reported as fully applied.
Security updates, AppArmor, and user screen locking remain
independent baseline controls.

Profiles are root-owned JSON data beneath `/var/lib/octoshield`. The helper
validates the document and treats its contents as data. Mutation uses the existing operation lock,
administrator authorization, change previews, and private transaction records.
Existing 1.0 policies remain in place until an administrator chooses a change.

### Editing and copying

**Settings → Profiles → Edit** and the terminal editor share `PROFILE_SETTINGS` in `src/lib/profiles.sh`. This list defines the terminal save argument order. **Review devices** and **Review connections** show saved choices without switching assignments. **Bluetooth service** controls the system daemon. Pairing remains in Ubuntu’s Bluetooth settings.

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
retry. A fresh switch to another profile reviews all five controls. Once all
steps are resolved, the temporary map is removed.

## Enforcement and recovery

UFW denies unsolicited incoming and routed traffic across IPv4 and IPv6 while
preserving outgoing connections. Profiles contain scoped port, protocol,
source, and interface exceptions, with optional expiration. Switching narrows
existing allowances before adding new ones and never resets or disables the
firewall as an intermediate step. Original settings are saved for explicit
restoration; external configuration drift is surfaced before replacement.

Only permanent allowances enter UFW's saved policy. Finite permissions require
an enabled, running status observer before application and are inserted into
IPv4/IPv6 UFW user chains after reload with a kernel UTC time match. Its inclusive
`--datestop` is the saved deadline minus one second. Missing time-match support
fails closed: there is no untimed fallback. The rule stops granting new access
at its deadline even when the observer or application is absent; established
connections retain the normal stateful policy. The observer verifies expiry and reconciles saved
metadata under the operation lock, independently of deadline enforcement.
Inert kernel rules remain until the next Apply or reload; expiry does not
rebuild permanent firewall policy. Reload
or reboot withdraws grants sooner, and expired access cannot reopen from disk.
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

When the managed collector changes externally, use **Monitoring → Enable** or **Disable**. Confirmation reviews the current unit state. OctoShield checks the unit and recovery record again before changing the assigned profile’s collector setting. This leaves the original baseline intact. Applying an entire profile cannot authorize that replacement.

## Status and interfaces

A root-owned background observer publishes a bounded, sanitized status
snapshot in `/run/octoshield/status.json`. Reading it does not require
administrator authentication. The GUI and CLI distinguish active, inactive,
partial, unknown, and unsupported states and identify stale observations.
Actual OS state determines status, rather than successful command exit alone.

**Settings → System checks** opens contextual **Inspection** for hardware, storage and network exposure. **Dashboard → Listening services → Inspect** uses the same view for service units.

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

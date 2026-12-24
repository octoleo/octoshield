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

Both editors use the named settings in `PROFILE_SETTINGS` from `src/lib/profiles.sh`.
This list also defines the order of the existing terminal save arguments.
An authenticated inspection returns the edited profile’s saved device and
connection choices. Expanding either list leaves live assignments untouched.

Both editors bind changes to the selected profile. One reviewed save stores
the preferences and applies only changed controls already using that profile.
A failed application can leave saved preferences awaiting a retry. The explicit
`profile set` and `profile rule-add` commands still save without applying.
Review the effective assignment before applying those edits.

Guided creation defaults to preferences only. A permission transfer includes
the source profile’s firewall rules with their original deadlines, connection
overrides and remembered USB approvals. For compatibility, the explicit
`profile create NAME SOURCE` command requests this transfer. Append
`preferences` to exclude permissions.

### Interrupted switches

The global profile is the requested destination. Each control keeps its last
verified assignment until the native adapter confirms the change. During a
global switch an optional `switch` map in the existing schema 1 document
records each step as skipped, applying, verified, failed or unverified. A
skipped step retains its earlier operation result and recovery history.
The backend derives a single switch state from the request, assignments,
results and outstanding steps. Overview, profile cards, the editor and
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

## Status and interfaces

A root-owned background observer publishes a bounded, sanitized status
snapshot in `/run/octoshield/status.json`. Reading it does not require
administrator authentication. The GUI and CLI distinguish active, inactive,
partial, unknown, and unsupported states and identify stale observations.
Actual OS state determines status, rather than successful command exit alone.

Additional inspection covers Thunderbolt/USB4 memory-access protection,
container and forwarding exposure, Secure Boot, and storage encryption.
Detection must explain limitations rather than imply those facilities have
been reconfigured. Notifications report blocked USB and network changes while
the application window is closed. Both interfaces expose the same profile
operations and approval semantics.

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

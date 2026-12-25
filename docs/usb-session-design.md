# OctoShield USB and administrator sessions

Open OctoShield on an active, unlocked local Ubuntu desktop. Select **Unlock**
and use Ubuntu's PolicyKit dialog to authenticate an administrator. The button
changes to **Cancel** until the broker confirms the session. A cancelled or
failed attempt returns to **Unlock** without replaying a pending request.
If OctoShield cannot verify the active local desktop, **Check again** repeats
that inspection. Only Ubuntu handles passwords.

A single authenticated session can run multiple reviewed operations. Select
**Lock** in the sidebar or press **Ctrl+L** to end access. The firewall,
USBGuard and other installed protections stay in force.

## Authorization boundary

A fixed, root-owned C broker is launched through `pkexec` with its internal
text authentication agent disabled. It communicates only over inherited pipes,
binds to the launching process and its local graphical login session, and
executes only the existing fixed Bash helper after independently validating
every action. Passwords are never received or stored by OctoShield.

Requests and confirmations carry correlated identifiers. Only one operation
can run at a time. Closing or locking the application, locking the desktop,
ending the login session, losing the launching process, or breaking the channel
revokes authorization. An already-authorized package operation may finish
safely, but the revoked session cannot accept further actions or confirmations.
Revocation takes priority even when a queued approval and a pipe hangup
arrive together. Old replies cannot restore a decision or populate the next
session. Locking clears operation details, previews, unsaved form values,
device rows, connection models and permission inventories. Saved policies
and private recovery records stay on disk.

OctoShield listens for login session removal and suspend. On resume it
checks the active graphical session again and requires a fresh administrator
unlock. A reply from before suspend cannot satisfy this check. There is no
shared sudo or PolicyKit authorization cache.

Package maintenance or replacement of the broker executable also revokes the
session. Requests use a bounded JSON-lines protocol with operation and prompt
identifiers. Helper diagnostic output travels separately from structured
results, and completion is reported only after the helper has exited and both
output streams have drained.

## Guided USB decisions

Initial enrollment starts in **Devices → Set up** or `octoshield apply usb`.
A switch preview alone cannot enable USBGuard. Physically identify each
device, including essential input and hubs. The helper rechecks the device set
before activation. A new profile can then include or skip eligible devices.
Confirm the resulting set. Preparing an inactive profile leaves the current
profile in effect.

The helper marks membership and recognition prompts with `usb_include` and
`usb_identify`. Only the validated event code selects the button labels.
A verified save can report `profile_saved` even if activation later fails.
The final result still requires the completion event and process exit.

The status observer publishes a bounded, sanitized inventory for navigation
without elevation. Device rows show current authorization, device type, port,
and the effective USB profile. A new blocked attachment opens a decision dialog
in an active, unlocked local desktop session, including when the main window is
closed. The user chooses to keep it blocked, allow this attachment once, or
remember it in the current USB profile. Cancel never authorizes a device.

A background prompt cannot approve anything. If the application has no
authenticated session, a positive decision requests administrator authentication
before applying it. The approval is bound to an opaque attachment token and the
profile displayed to the user; the privileged backend rechecks both immediately
before applying the decision. Device replacement, daemon restart or a profile
change invalidates an old decision. Existing input/storage disruption safeguards
remain in place. Dismissed attachments do not repeatedly reopen the same dialog.

The helper verifies a remembered grant against both saved rules and the
observed device. **Block now** keeps its saved approval. **Allow now** resumes
that device without a duplicate rule. **Forget** removes one approval in the
effective profile and stops access if connected. An unplugged device needs
only the reviewed USBGuard rule removed. Other temporary grants remain valid.
A reconnect during review requires a new decision. Saved approvals require an
authenticated read and clear when the app locks.

The `octoshield usb` menu retains terminal review and authorization.
Automatic prompts are independent of desktop notifications and USBGuard
enforcement. When no prompt agent handles a pending device, the notifier can
offer a link to **Devices**. USB event counts do not issue a second alert.

The observer refreshes a separate `/run/octoshield/usb.json` snapshot every two
seconds after collection, with a ten-second freshness limit. Slow system-wide
inspection does not delay that loop or extend the lifetime of old observations.
Only sanitized display data and opaque attachment tokens are public; USB serials
and native policy hashes stay private. Cache failure removes actionable device
rows and dismisses stale decisions.

## Verification

Broker and desktop tests cover queued approvals on disconnect, suspended
sessions, late replies, changed reviews, cancellation, private state after a
new unlock, and protected work continuing to completion. Physical devices,
real PolicyKit dialogs and desktop suspend and resume require a recoverable
test machine. See [the testing guide](testing.md).

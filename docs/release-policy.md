# Maintenance release policy

Use the patch increment for maintenance releases. Keep every change for one release on its agreed version until publication. The version helper carries a patch digit of nine into the next minor version.

Every shipped application fix must include a new synchronized version in the CLI, GTK application, Debian changelog, and AppStream metadata. Run `bash scripts/version.sh --check` before merging. A merged source change is not an installed application update.

Before reporting a fix as released, verify the main-branch publication workflow, the new GitHub release and its Ubuntu-specific Debian assets. Keep existing published releases immutable. Document the installed version required by a fix; users must install the newer package and restart the application to load its frontend and helper.

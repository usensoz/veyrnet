# Changelog

## v0.1.0-rc2

- Report Windows agent readiness after initialization and remove owned WireGuard service entries during tunnel teardown.
- Schedule tunnel expiry against the active lease deadline and bound worker diagnostics by the remaining lease.
- Deny network logons on the Windows management pipe.
- Build a native Windows installer and provide Linux systemd installation and removal scripts.
- Test Windows installation, in-place upgrade and uninstallation before release packaging.

## v0.1.0-rc.1 — initial release candidate

- Added HTTPS enrollment, SQLite controller state, administration and audit history.
- Added background WireGuard agents, protected local management and client diagnostics.
- Added bidirectional peer policy, device revocation and offline authorization leases.
- Added isolated Linux network testing, deployment examples and release packaging.

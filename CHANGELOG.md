# Changelog

## v0.2.0-rc.1

- Use indexed peer lookups and expand access rules for the requesting device during synchronization.
- Validate Linux systemd installation, upgrade and removal, preserve enrollment state across compatible database upgrades, and build component archives for Linux controllers and relays.
- Record CPU ticks in repeatable namespace soak tests and report native Windows or Linux platform details in diagnostics.
- Keep the stable gate open for physical Windows tunnel, cross-internet connectivity and remaining upgrade validation.

## v0.2.0-alpha.1

- Add opt-in self-hosted TLS relay and STUN services. Relay authorization uses short-lived controller grants bound to each device and TLS session.
- Use Pion ICE to negotiate direct UDP paths and use the relay when no ICE path is available. Both paths transport encrypted WireGuard datagrams.
- Add the optional native Windows desktop, selected path and measured ICE RTT in peer status, and the `netcheck`, `routes` and `relay status` commands.
- Report platform, agent version and last activity in controller inventory. Add local audit and relay inventory commands.
- Schedule agent reconciliation by timer and limit repeated database heartbeat writes.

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

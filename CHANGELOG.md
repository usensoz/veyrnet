# Changelog

## v0.3.1 — 2026-12-21

- Switch between Turkish and English in the local console. The initial language follows the browser.
- Select a path count to filter peers, clear an empty search in one step and open Help for connection troubleshooting.
- Check Windows upgrades from the published v0.3.0 installer and test language switching and keyboard interaction in Chromium.

## v0.3.0 — 2026-12-18

- Add release automation with verified install, upgrade and release checks, Linux package validation, browser UI tests and bounded module-download retries.
- Update Pion DTLS from v3.1.9 to v3.1.16 after the dependency scan flagged six advisories in the ICE dependency graph.

- Add a loopback-only web console with live device health, filters, traffic and authorized ping.
- Resolve authorized names, IDs and IPs with the local agent. Discard stale ICMP observations and reconcile probe identity in linear time.
- Switch new project revisions to the VeyrNet Noncommercial Source License 1.0. Earlier AGPL grants are unchanged.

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

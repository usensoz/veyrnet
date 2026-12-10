# Validation and upgrades

## Platform matrix

| Target | Evidence | Remaining checks |
| --- | --- | --- |
| Windows 11 AMD64, build 26300 | Local agent and CLI smoke; native desktop window and control creation | Desktop enrollment and tunnel traffic on two Windows devices |
| Windows Server 2025 AMD64 | CI compile, Go tests, installer lifecycle on release jobs | WireGuard traffic with a native server peer |
| Windows 10 AMD64 | Windows AMD64 cross-build | Installer, GUI, service and packet exchange |
| Windows Server 2022 AMD64 | Windows AMD64 build and Go CI | Service lifecycle, native WireGuard packet exchange and upgrade |
| Windows Server 2016, 2019 AMD64 | Windows AMD64 cross-build | Service lifecycle, WireGuard driver availability, packet exchange and upgrade |
| Windows Server 2012 R2 | Unsupported by the current Go runtime | Use a current Windows release for the agent or use a supported Linux peer |
| Ubuntu 24.04 AMD64 | CI network namespaces, encrypted ICMP and TCP traffic, revocation and lease expiry | Physical NIC and internet tests |
| Debian AMD64 | Linux AMD64 cross-build | Native package installation and runtime |
| Ubuntu 24.04 ARM64 | CI verified native controller, agent, relay, direct and relayed ICMP/UDP/TCP traffic | Physical ARM64 and other distributions |
| Port-preserving and restrictive NAT | Linux AMD64 namespaces verified direct across two NAT routers, relay over destination-dependent NAT, and direct recovery after unblocking UDP | Separate internet links, external IPv6 paths, captive or proxy-only environments |

Review the specific release workflow before interpreting any build or CI result. [Go platform requirements](https://go.dev/wiki/MinimumRequirements#windows)

## Isolated owner test procedure

1. On each authorized test machine, save the OS version, package SHA-256, WireGuard version and `veyrnet version` output. Use an isolated controller and two disposable peer accounts. With a separate enrollment key for each peer, apply a two-group policy and record the assigned IDs and IPs.
2. Check `veyrnet status --json`, `veyrnet netcheck --json` and `veyrnet peers --json`. Test `veyrnet ping PEER`. Where the target offers the authorized service, test `ssh USER@MESH_IP`, `scp TEST_FILE USER@MESH_IP:TEST_DESTINATION`, and Windows `mstsc /v:MESH_IP`. Compare SHA-256 digests after TCP file transfer.
3. For UDP and long-lived TCP, run separate `iperf3 -s -B MESH_IP` and client tests `iperf3 -c MESH_IP -u -b 1M -t 30` and `iperf3 -c MESH_IP -t 120`. Allow traffic only to the disposable test service using the normal host firewall.
4. Repeat on a single LAN, separate internet connections and a network with blocked UDP egress. Use `--ice` and a self-hosted STUN service where appropriate. Confirm the observed path, run the workload and record results. Change one peer's connection and confirm the same identity reconnects. Repeat in forced relay mode on both nodes.
5. Restart the controller, relay and one agent separately. Test revocation of the other peer and measure the time until traffic stops. After a controller outage longer than the lease, verify the interface or routes have been removed. Record unexpected cleanup delays.
6. On Windows use the desktop to enroll a disposable identity, copy its IP, disconnect and reconnect, run diagnostics, change appearance, and minimize to and restore from the tray. Verify that exiting the desktop leaves the service independent. On native Linux run the packaged systemd installer and uninstaller. Verify normal uninstall leaves protected state for reinstall.

Keep raw credentials and private keys out of test records. Record exact versions, elapsed times, censored hostnames where needed, and observed or missing evidence. Repeat per platform rather than transferring runtime claims across distributions or Windows builds.

## Upgrades and rollback

Stop services before copying state. Back up the complete controller state and agent state using the [deployment guide](deployment.md). For each of `v0.1.0-rc.1 → v0.1.0-rc2`, `v0.1.0-rc2 → v0.2.0-alpha.1`, and `v0.2.0-alpha.1 → v0.2.0-rc.1`, do the following on a disposable copy first:

1. Save device IDs, public keys, IP addresses and policy. Save a SHA-256 digest of each private identity file to a protected local record.
2. For Windows run the new installer over the existing default installation. On Linux run `sudo bash install-linux.sh PACKAGE_DIRECTORY agent` and, on the controller, the corresponding `controller` command. Existing service arguments, CA, and protected data are part of the upgrade.
3. Confirm unchanged device and mesh identity, policy and connectivity after restart. A changed private key or unexpected new enrollment fails the upgrade test.
4. Stop services before rollback. Reinstall the preceding binaries and matching GUI/installer. The v0.2 inventory tables add metadata to the existing SQLite schema, allowing the older direct controller to read and update the existing core state. Stop the new client options `--ice` and `--relay` when reverting the agent.
5. Restore the saved snapshot only if the core state has become unusable. Review revocations and consumed enrollment keys before restoring connectivity because a stale snapshot can resurrect them.

The published RC1 already used Veyrnet paths. Repository history includes no older pre-release packaging or state schema from which an automatic migration can be verified. For an independently installed older build, keep the original state protected, identify its file layout, and test a copy in isolation before any migration.

## Soak and measurement

Run `sudo bash tests/e2e/soak-linux.sh dist/linux-amd64 60` on an isolated Linux runner. To run for 24 hours pass `86400` in place of `60`. The test emits elapsed time and Linux process RSS/CPU tick samples. Treat namespace reliability and benchmark figures as evidence for the specified runner only.

`go test ./internal/database ./internal/relay -run '^$' -bench . -benchmem` measures individual operations. A Windows 11 build 26300 host with Go 1.27.5 and Core i5-13420H measured 1.321 ms/op for key creation and enrollment, 44.37 µs/op for synchronization without authorized peers, and 75.15 ns/op with 0 allocs/op for in-process forwarding of a 1280-byte datagram.

An Ubuntu 24.04 AMD64 CI runner completed a 45-second relay soak with controller and agent restarts, repeated session reconciliation, and tunnel down/up cycles. The controller RSS samples were 13,360–14,184 KiB, the two agent parent process samples were 15,216–17,056 KiB, and the relay samples were 8,948–9,600 KiB. Separate namespace runs transferred a verified 2 MiB file at approximately 280 MB/s through native direct WireGuard and 47 MB/s through the TLS relay. These are single small transfers on one virtual host. [CI samples](https://github.com/usensoz/veyrnet/actions/runs/48612487633)

The `v0.2.0-rc.1` tag completed a 90-second relay soak on an isolated Ubuntu 24.04 AMD64 CI runner. At the 82-second sample, RSS was 15,628 KiB for the controller, 15,392 and 16,256 KiB for the agent parent processes, and 10,408 KiB for the relay. Between the 21-second and 82-second samples, those same processes used 8, 11, 9 and 9 CPU ticks respectively at 100 ticks per second. [Tagged soak job](https://github.com/usensoz/veyrnet/actions/runs/48650597263/job/149524633580)

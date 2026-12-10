# Implementation status

## v0.1.0-rc2 checkpoint

- Baseline `13bc0a4` is the remote main commit after tag `v0.1.0-rc.1`. Local Go build, tests, vet, module verification and the source vulnerability scan passed. [Remote baseline CI](https://github.com/usensoz/veyrnet/actions/runs/48600681714)
- RC2 adds readiness tracking, deadline-driven authorization expiry, local IPC restrictions and native Windows and Linux installation paths. Windows AMD64 and Linux AMD64/ARM64 cross-builds succeeded. The Windows setup compiled with WinGet-installed Inno Setup 6.7.3.
- Host is Windows 11 AMD64 build 26300 with Windows PowerShell 5.1, Go 1.27.5, Git 2.56.1, Node.js 24.16.0, npm 12.2.1 and WireGuard 1.1.1. Windows reports a pending reboot. The bootstrap file is blocked by the host PowerShell execution policy. The local race build needs a C compiler. CI uses Linux for race testing.
- The host has an existing Veyrnet service. Installer replacement and removal are assigned to the Windows CI runner. Windows real tunnel traffic, Linux ARM64 runtime and legacy Windows Server runtime need separate evidence.
- RC2 tag points to `a9c4bce`. Windows Server 2025 CI passed initial setup, in-place installation, installed CLI/IPC and uninstallation. Linux AMD64 CI passed direct WireGuard packet exchange, revocation and offline teardown. Docker, automated Linux race tests, Go vulnerability scans and packaging passed. [RC2 release workflow](https://github.com/usensoz/veyrnet/actions/runs/48606268815)

## v0.2.0-alpha.1 checkpoint

- Tag points to `380ddeb`. Implemented configurable TLS 1.3 relay transport with controller-signed, channel-bound device grants, bilateral policy enforcement and bounded queues. Agents forward opaque WireGuard datagrams over an authenticated relay session or the ICE transport. STUN discovery and UDP data use the same bound socket when STUN is configured.
- Ubuntu AMD64 CI verified direct and relayed ICMP, UDP and TCP transfer, same-LAN ICE preference, fallback and direct recovery, traversal across two port-preserving NAT routers, relay fallback under endpoint-dependent UDP mappings, revocation and offline expiry. Ubuntu ARM64 passed direct and relay traffic. Windows Server 2022 and 2025 passed automated Go checks. [Alpha source CI](https://github.com/usensoz/veyrnet/actions/runs/48613095459)
- A Windows 11 fixture launched the native desktop and identified the Connect, Disconnect, Copy mesh IP, Diagnostics, Settings and About controls by their Win32 button names. Desktop actions and Windows tunnel traffic still require an authorized two-peer test.
- The original RC1, RC2, local alpha build and RC2 rollback opened the same Windows SQLite fixture and preserved its enrollment key record. An integration test exercises enrolled device ID, key, address and credential preservation on the legacy schema. [Release workflow](https://github.com/usensoz/veyrnet/actions/runs/48613646347)
- The alpha prerelease is published. A fresh download of all five release assets matched the published SHA-256 manifest. [Alpha downloads](https://github.com/usensoz/veyrnet/releases/tag/v0.2.0-alpha.1)

## v0.2.0-rc.1 checkpoint

- Stable remains gated on physical Windows packet exchange, GUI workflow tests, supported distributions and Windows releases, separate-internet NAT and relay tests, and full enrolled-state upgrades and rollback. The next owner test is to install the verified RC on two isolated Windows peers, exercise enrollment and packet exchange, and record device identity and connectivity across the upgrade and rollback path. [Owner test procedure](docs/validation.md#isolated-owner-test-procedure)
- Last local successful cross-build covered Windows AMD64, Linux AMD64 and Linux ARM64 on Go 1.27.5 and the optional desktop. Local Go tests, vet, module verification and the source vulnerability scan passed. Local race testing needs a C compiler. Linux GitHub Actions runs the race detector and source scan.
- Benchmarks on Windows 11 build 26300, Go 1.27.5, Core i5-13420H measured 1.321 ms/op for creation of a key plus enrollment, 44.37 µs/op for a local synchronization without authorized peers, and 75.15 ns/op for routing a 1280-byte datagram through an in-process relay queue. [Measurement details](docs/validation.md)
- Tag `v0.2.0-rc.1` points to `0c392b1`. Windows 11 AMD64 build 26300.9974 with Go 1.27.5 passed formatting verification, vet, uncached Go and controller integration tests, and module verification. [Tagged release workflow](https://github.com/usensoz/veyrnet/actions/runs/48650597263)
- Tagged CI passed Go checks on Windows Server 2022 and 2025, the race detector and dependency scan on Ubuntu 24.04 AMD64, and the isolated Linux namespace matrix on Ubuntu 24.04 AMD64 and ARM64. The Ubuntu AMD64 native systemd and Docker checks passed.
- Windows Server 2025 installed the published RC1, RC2 and Alpha builds in sequence, then upgraded to this RC, reinstalled it, rolled back to Alpha, reinstalled the RC, and uninstalled. The installer job verified running service and local IPC after each setup and preservation of the tunnel ownership marker across upgrade and rollback.
- GitHub published `v0.2.0-rc.1` as a prerelease. All nine package hashes matched `SHA256SUMS`, all 13 CycloneDX SBOMs were checked, the source archive matched the tag, and the packaged Windows installer matched the tested unsigned installer. GitHub asset digests matched the local package files and the public manifest downloaded successfully. Local copies are under `release/v0.2.0-rc.1/` and extracted binaries are under `dist/v0.2.0-rc.1/`. [RC downloads](https://github.com/usensoz/veyrnet/releases/tag/v0.2.0-rc.1)

## v0.1.0-rc.1 baseline

Veyrnet v0.1.0-rc.1 is a release candidate. The Linux AMD64 namespace test passed on GitHub Actions.

| Phase | Status |
| --- | --- |
| 1. Environment and configuration | Git initialized on Windows AMD64. Go 1.27.5, Git, Node.js and npm available. Configuration flags and environment overrides implemented. |
| 2. Database, IPAM, enrollment | SQLite migration and WAL, transactional monotonic IPv4 allocation, hashed tokens and credentials, durable audit records. Tests cover concurrent enrollment across database handles, reuse, expiry, exhaustion, migration and secret storage. |
| 3. Controller | Verified HTTPS startup and API integration, authorization, inventory, health, readiness and SQLite restart recovery. Administrative access uses local state permissions. |
| 4. WireGuard | Verified kernel tunnel activation, traffic and cleanup on Linux AMD64 in isolated network namespaces. Windows data-plane and Linux ARM64 runtime remain unverified. |
| 5. Agent and IPC | Built background agents and client CLI. Exercised Windows named-pipe access, TLS enrollment, identity persistence, diagnostics, down and logout with actual binaries. No tunnel was activated. |
| 6. Policy and diagnostics | Verified deny-by-default policy, controller revocation and worker expiry with unit tests. The Ubuntu AMD64 namespace test verified traffic termination within the test window after device revocation and controller loss. |
| 7. Tests and deployment | Added CI, systemd and Windows service recipes, Compose, proxy example, deployment and security documentation. Windows agent service installation was verified. The tagged candidate's Docker initialization failed the protected state directory check. |
| 8. Build and release | Go formatter, vet, tests, module verification and Windows source vulnerability scan passed. Built all nine binaries and generated per-binary SBOMs and SHA-256 checksums under dist/. Release workflow prepares artifacts without publishing. |

## Baseline verification gaps

- The baseline validated Linux ARM64 by cross-compilation. The Linux AMD64 namespace test passed on Ubuntu 24.04. [GitHub Actions run](https://github.com/usensoz/veyrnet/actions/runs/48600039691/job/149343365108)
- Windows NT 10.0.26300 ran the controller and IPC smoke tests. Native Windows packet exchange, tunnel teardown and Windows Server runtime were pending at this checkpoint.
- `go test -race ./...` requires CGO. Enabling CGO reported that gcc was absent. A portable compiler execution command was blocked by the host execution policy. CI runs the race detector on Linux.
- The controller and Windows tunnel worker rely on the documented operating-system trust and cleanup assumptions in SECURITY.md. No independent security audit has been performed.

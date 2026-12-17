# Implementation status

## Local console preview

Development only. Panel logic was checked in Node.js with synthetic agent responses. Browser rendering is unverified. The direct namespace test exercises the real dashboard HTTP and IPC paths. The development workspace lacks a Go compiler. Consult CI for Go formatting, vet, tests, builds and namespace results for the exact commit. Validate two real Windows peers, packaging and upgrade behavior before release. Check licensing provenance before distributing new binaries.

## v0.1.0-rc2 checkpoint

- Baseline `13bc0a4` is the remote main commit after tag `v0.1.0-rc.1`. Local Go build, tests, vet, module verification and the source vulnerability scan passed. [Remote baseline CI](https://github.com/usensoz/veyrnet/actions/runs/48600681714)
- RC2 adds readiness tracking, deadline-driven authorization expiry, local IPC restrictions and native Windows and Linux installation paths. Windows AMD64 and Linux AMD64/ARM64 cross-builds succeeded. The Windows setup compiled with WinGet-installed Inno Setup 6.7.3.
- Host is Windows 11 AMD64 build 26300 with Windows PowerShell 5.1, Go 1.27.5, Git 2.56.1, Node.js 24.16.0, npm 12.2.1 and WireGuard 1.1.1. Windows reports a pending reboot. The bootstrap file is blocked by the host PowerShell execution policy. The local race build needs a C compiler. CI uses Linux for race testing.
- The host has an existing Veyrnet service. Installer replacement and removal are assigned to the Windows CI runner. Windows real tunnel traffic, Linux ARM64 runtime and legacy Windows Server runtime need separate evidence.
- RC2 tag points to `a9c4bce`. Windows Server 2025 CI passed initial setup, in-place installation, installed CLI/IPC and uninstallation. Linux AMD64 CI passed direct WireGuard packet exchange, revocation and offline teardown. Docker, automated Linux race tests, Go vulnerability scans and packaging passed. [RC2 release workflow](https://github.com/usensoz/veyrnet/actions/runs/48606268815)

## Alpha connectivity checkpoint

- Implemented configurable TLS 1.3 relay transport with controller-signed, channel-bound device grants, bilateral policy enforcement and bounded queues. Agents use per-peer loopback proxy sockets to carry opaque WireGuard datagrams.
- Windows AMD64 application tests passed, including actual TLS relay authorization and frame delivery. The in-process forwarding queue benchmark on Go 1.27.5, Windows 11 AMD64, Core i5-13420H measured 59.64 ns/op, 0 B/op and 0 allocs/op at a 1280-byte payload. This benchmark excludes socket I/O and encryption.
- Next verify Linux namespace traffic, revocation, and relay restart. Add same-transport ICE discovery and negotiation, then verify direct preference and fallback before labeling the features ready.

## v0.1.0-rc.1 baseline

VeyrNet v0.1.0-rc.1 is a release candidate. The Linux AMD64 namespace test passed on GitHub Actions.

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

## Remaining verification

- Linux ARM64 remains compile-tested. The Linux AMD64 namespace test passed on Ubuntu 24.04. [GitHub Actions run](https://github.com/usensoz/veyrnet/actions/runs/48600039691/job/149343365108)
- Windows NT 10.0.26300 ran the controller and IPC smoke tests. Establish two authorized WireGuard peers on an isolated Windows test setup and exercise tunnel teardown before advertising Windows data-plane support. Windows Server runtime remains unverified.
- `go test -race ./...` requires CGO. Enabling CGO reported that gcc was absent. A portable compiler execution command was blocked by the host execution policy. CI runs the race detector on Linux.
- The controller and Windows tunnel worker rely on the documented operating-system trust and cleanup assumptions in SECURITY.md. No independent security audit has been performed.

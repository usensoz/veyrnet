# Implementation status

VeyrNet v0.1.0-rc.1 is a release candidate. Real tunnel verification is the outstanding acceptance gate.

| Phase | Status |
| --- | --- |
| 1. Environment and configuration | Git initialized on Windows AMD64. Go 1.27.5, Git, Node.js and npm available. Configuration flags and environment overrides implemented. |
| 2. Database, IPAM, enrollment | SQLite migration and WAL, transactional monotonic IPv4 allocation, hashed tokens and credentials, durable audit records. Tests cover concurrent enrollment across database handles, reuse, expiry, exhaustion, migration and secret storage. |
| 3. Controller | Verified HTTPS startup and API integration, authorization, inventory, health, readiness and SQLite restart recovery. Administrative access uses local state permissions. |
| 4. WireGuard | Linux kernel and official Windows service backends compile. Real tunnel activation, transfer, and native cleanup remain unverified on both platforms. |
| 5. Agent and IPC | Built background agents and client CLI. Exercised Windows named-pipe access, TLS enrollment, identity persistence, diagnostics, down and logout with actual binaries. No tunnel was activated. |
| 6. Policy and diagnostics | Verified immutable deny-by-default policy and controller revocation. Tested independent worker expiration and failure teardown against a recording backend. End-to-end revocation timing still requires real WireGuard. |
| 7. Tests and deployment | Added Linux namespace test, CI jobs, systemd and Windows service recipes, Compose, proxy example, deployment and security documentation. Docker and service installation have not been exercised here. |
| 8. Build and release | Go formatter, vet, tests, module verification and Windows source vulnerability scan passed. Built all nine binaries and generated per-binary SBOMs and SHA-256 checksums under dist/. Release workflow prepares artifacts without publishing. |

## Remaining verification

- Linux AMD64 and ARM64 are cross-compiled. This Windows host has no installed WSL distribution or Docker. Run `sudo bash tests/e2e/linux-netns.sh dist/linux-amd64` on an isolated Linux runner with kernel WireGuard and the listed tools. Verify the Docker controller job there as well.
- Windows NT 10.0.26300 ran the controller and IPC smoke tests. Establish two authorized WireGuard peers on an isolated Windows test setup and exercise tunnel teardown before advertising Windows data-plane support. Windows Server runtime remains unverified.
- `go test -race ./...` requires CGO. Enabling CGO reported that gcc was absent. A portable compiler execution command was blocked by the host execution policy. CI runs the race detector on Linux.
- The controller and Windows tunnel worker rely on the documented operating-system trust and cleanup assumptions in SECURITY.md. No independent security audit has been performed.

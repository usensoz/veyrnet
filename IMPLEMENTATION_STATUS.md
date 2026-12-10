# Implementation status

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

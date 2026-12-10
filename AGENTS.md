# Veyrnet repository

Use Go version declared in `go.mod`. Format Go changes and run vet, unit tests, and the relevant integration suite. The Linux namespace suite must run on an isolated runner with network administration privileges.

Keep Windows service, systemd, IPC, and state paths compatible with installed versions. Secure enrollment, deny-by-default policy, WireGuard identity, and authorization expiry must survive changes. Keep local credentials and release build outputs out of Git.

Read [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) for the active checkpoint. Record the validation environment and gate publication on build, integration, packaging, and platform evidence. Preserve existing tags and publish only verified artifacts.

# Threat model

| Scenario | Control and residual risk |
| --- | --- |
| Controller compromise | A controller can change policy, replace advertised public keys and mint credentials. Existing private keys remain on devices. Isolate a compromised controller and recover with fresh credentials and policy. |
| Device compromise | Privileged malware can read a device's local credential and WireGuard key and access authorized peers. Revoke the identity and re-enroll a rebuilt device. |
| Credential theft | Random bearer credentials are hashed in SQLite. A stolen device bearer can read its network configuration and change its advertised endpoint. WireGuard impersonation additionally requires the private key. |
| Unauthorized enrollment | Keys are single use, expire, and are consumed transactionally. Theft before use lets the thief claim the enrollment. Revoke outstanding keys and check inventory before authorizing a device. |
| Peer impersonation | Peer authorization binds immutable IDs to WireGuard public keys and distinct /32s. A stolen private key or compromised controller compromises this binding. |
| Key exposure | Linux files use owner-only permissions. Windows state uses a restricted DACL and stores the active tunnel configuration in that protected state. Elevated processes, backups and memory dumps can expose keys. |
| Malicious configuration | Agents validate pool, identity, addresses, endpoints and duplicates. Route conflicts block activation. A trusted controller can still authorize hostile peers or advertise hostile endpoints. |
| Metadata visibility | The controller sees device IDs, names, public keys, tunnel IPs, advertised endpoints and last heartbeats. VPN payloads travel directly between peers. |
| Offline authorization | A worker expires leases independently of controller communication. A revoked participant may retain access up to expiry and platform cleanup delay. If the worker is killed, native state may survive until service restart or operator cleanup. |
| Local management | Root or Windows administrators are trusted. Socket or pipe access is restricted, and the CLI verifies server privilege before sending credentials. |
| Availability | Request and header limits, timeouts and rate limits constrain individual sources. Publicly exposed deployments need their own protections against distributed floods. |
| MVP limitations | IPv4 only, direct endpoints, no hole punching or relays, no IP recycling and limited peer reachability diagnostics. Windows and Linux still need real tunnel verification. |

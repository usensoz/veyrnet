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
| Metadata visibility | The controller sees inventory, endpoints, ICE descriptions and heartbeats. A relay sees the forwarding identities, lengths and timing of encrypted WireGuard datagrams. |
| Offline authorization | A worker expires leases independently of controller communication. A revoked participant may retain access up to expiry and platform cleanup delay. If the worker is killed, native state may survive until service restart or operator cleanup. |
| Local management | Root or Windows administrators are trusted. Socket or pipe access is restricted, and the CLI verifies server privilege before sending credentials. |
| Availability | Request and header limits, timeouts and rate limits constrain individual sources. Publicly exposed deployments need their own protections against distributed floods. |
| Relay isolation | One controller trust domain per signing key. Both devices need unexpired grants permitting the other. The relay cannot mint grants with its public verification key. TLS exporter proofs prevent captured authorization messages being replayed on a new connection. A compromised relay can drop, delay, replay or replace ciphertext, with WireGuard providing end-to-end authentication and replay protection. |
| ICE and STUN | Authenticated controller synchronization distributes ICE descriptions only for authorized peers. Candidate and negotiation counts are bounded. The selected socket carries WireGuard packets. Malicious authorized peers may still cause network probes or denial of service. |
| Resource limits | Relay enforces connection, queue, frame, authorization rate, packet rate and I/O timeout limits. A distributed attack can exhaust those limits or the underlying network. Keep the relay health listener private. |
| Current limits | Mesh addresses are IPv4. ICE is opt-in and has a per-agent peer budget. Restrictive NAT may require relay. The relay uses one TLS stream per device and TCP head-of-line blocking can delay packets. |

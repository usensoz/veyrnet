# Security

Report vulnerabilities privately via GitHub private reporting when enabled or through the author's contact channel at [zelrah.dev](https://zelrah.dev). Include the affected version, OS, reproduction steps, and the scope of any exposure. Keep live credentials out of reports.

Controller administrators are users who can access the protected state directory. Agents use per-device credentials over verified TLS. The controller stores hashes of high-entropy bearer credentials and receives only the public WireGuard key. Protect agent state, the controller database, CA files and backups.

Agents poll approximately every two seconds under healthy conditions. An authorization lease defaults to 60 seconds, the maximum, from the start of the successful sync request. After revocation, the revoked device tears down its tunnel on its next authentication rejection. Other agents drop that device when they successfully reconcile. If a controller cannot be reached, the tunnel worker starts cleanup when the last authorization expires. OS cleanup can take additional time. Suspension, concurrent agent and worker failure, or a stuck OS networking operation can delay enforcement. Investigate surviving native interfaces after a crash before trusting that policy has been enforced.

Rules grant bidirectional peer access at the IP layer. Use host firewalls for application and port policies. See the [threat model](docs/threat-model.md). This MVP has had no independent security audit or production certification.

The opt-in connectivity transport keeps WireGuard authentication and encryption in the data plane. The relay can observe device IDs, transport addresses, datagram lengths and timing. Use a separate signing seed for each controller trust domain and keep the seed on the controller. The relay uses only the verification key. Grants expire within the controller lease and require proof of the ephemeral agent key bound to the TLS session. Offline relay grants retain their authorization until expiry. Keep controller and relay clocks synchronized.

Only give a device peer access when you trust it to participate in endpoint negotiation. Authorized peers may advertise addresses that trigger bounded ICE checks. The bundled STUN endpoint only reports observed bindings and applies a global response limit. Its responses are unauthenticated and should be used only for candidate discovery. A STUN response alone never establishes peer identity.

# VeyrNet v0.3.0

Self-hosted IPv4 mesh VPN with a private network console and a noncommercial source license.

## Download

- **Ubuntu 24.04 AMD64 / ARM64** — select the matching Linux archive. It contains the agent, client, controller, relay, service definitions, install scripts and SBOMs.
- **Windows AMD64 preview** — select the setup executable or ZIP. Install official WireGuard separately. Installer and local agent checks are included in the release gate. Real Windows-to-peer tunnel traffic is still being validated.
- **Source** — download the corresponding source archive. Verify every selected download against SHA256SUMS before installing.

## What's new

- Private loopback console with a device and path overview, peer search, IP copy, ICMP checks and live authorization state.
- Name or immutable-ID lookup scoped to locally authorized peers.
- Updated Pion DTLS dependency, expiring probe observations, and authenticated relay/ICE improvements from the v0.2 series.
- Repeatable build, browser, package lifecycle, vulnerability, SBOM and real isolated Linux WireGuard tests.

## Support scope

Linux direct and encrypted relay traffic, authorization, revocation and offline teardown are covered by CI. AMD64 also exercises NAT, restrictive UDP, ICE fallback and a short soak. The release workflow verifies the exact published source revision. External Internet interoperability, long-duration production load, independent security audit and Windows data-plane compatibility remain outstanding. The VPN is private mesh connectivity. Subnet routing, DNS, exit nodes, mobile and macOS are not included.

See the deployment and security guides in the archive. Back up protected state and use the same version of the controller, client and agent when upgrading.

## License

VeyrNet Noncommercial Source License 1.0. Source inspection, modification and noncommercial distribution are allowed under the license. Commercial operation requires prior written permission. Existing AGPL releases retain their original terms. Third-party licenses are included.


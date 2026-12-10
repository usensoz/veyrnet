# Veyrnet

**Your network. Your infrastructure. Your rules.**

Veyrnet is a self-hosted mesh VPN by Umut Şensöz. It uses HTTPS for enrollment and configuration, SQLite for controller state, and WireGuard for direct encrypted peer traffic. It requires no external account, commercial coordination service, or telemetry. [GitHub repository](https://github.com/usensoz/veyrnet) · [Author website](https://zelrah.dev)

The v0.2 series adds experimental self-hosted relay and ICE connectivity alongside direct WireGuard. Consult the release notes and [compatibility matrix](docs/validation.md) for the environments and transports verified for each build.

## Architecture

```mermaid
flowchart LR
    Admin["Administrator CLI"] -->|Local state permissions| DB[("SQLite")]
    C["veyrnetd"] --> DB
    A["Agent A"] -->|HTTPS enrollment and sync| C
    B["Agent B"] -->|HTTPS enrollment and sync| C
    CA["veyrnet CLI A"] -->|Local socket or pipe| A
    CB["veyrnet CLI B"] -->|Local socket or pipe| B
    A <-->|Direct encrypted WireGuard UDP| B
    A <-->|WireGuard datagrams over TLS| R["Self-hosted relay"]
    B <-->|WireGuard datagrams over TLS| R
    A -->|Optional UDP discovery| S["STUN"]
    B -->|Optional UDP discovery| S
```

Each agent generates its WireGuard key locally. The controller sees public keys and connection metadata. Peer access requires an explicit bidirectional group rule. A local tunnel worker enforces the controller's short authorization lease.

| Capability | v0.2 series |
| --- | --- |
| Enrollment | Single-use expiring keys, separate device credentials, immutable IDs |
| Addressing | Configurable RFC1918 IPv4 pool, peer-specific /32 routes |
| Access | Deny by default, bidirectional group rules, revocation |
| Transport | Direct WireGuard, opt-in ICE UDP negotiation, self-hosted TLS relay |
| Operations | Background agents, optional Windows desktop, inventory, audit history, path and peer diagnostics |
| Outside scope | Exit nodes, subnet routing, private DNS, SSO, mobile and macOS |

## Platform verification

| Platform | Build | Runtime evidence |
| --- | --- | --- |
| Windows AMD64 | Built | Tested HTTPS enrollment, local state, agent service startup, named-pipe IPC, and WireGuard tool detection on Windows NT 10.0.26300. Tunnel activation and transfer remain unverified. |
| Windows Server AMD64 | Windows binary built | Go tests pass on Server 2022 and 2025. Installer, service and local IPC have been exercised on Server 2025. Native tunnel traffic remains unverified. Windows Server 2012 R2 predates the Windows minimum for current Go. [Go minimum requirements](https://go.dev/wiki/MinimumRequirements#windows) |
| Linux AMD64 | Built | Ubuntu 24.04 CI verified native systemd installation and real WireGuard traffic, revocation, and offline teardown in isolated network namespaces. |
| Linux ARM64 | Built | Ubuntu 24.04 ARM64 CI verified direct and relayed WireGuard traffic in isolated network namespaces. |

## Install

Build with Go 1.27.5 using `bash scripts/build.sh`, or download your target's binaries from [GitHub Releases](https://github.com/usensoz/veyrnet/releases). Check each download against `SHA256SUMS` before renaming it to its command name, keeping the `.exe` suffix on Windows. On Linux, install `wireguard-tools`, `iproute2`, and `iputils-ping` for a kernel with WireGuard support. Install the binaries in `/usr/local/bin` and use the [systemd units](deployments/systemd/) for persistent operation.

On Windows, install [official WireGuard](https://www.wireguard.com/install/) in Program Files and run the AMD64 setup executable. For scripted installation with a private CA, use an elevated PowerShell session with an execution policy that trusts the script. Add `-ControllerCA C:\path\ca.pem` to the following command.

```powershell
.\scripts\install-agent.ps1 -SourceDirectory .\dist\windows-amd64
& "$env:ProgramFiles\Veyrnet\veyrnet.exe" version
```

## Start a controller

Use a DNS name and a PEM certificate chain whose SAN matches it. The account that runs the controller owns its protected state directory and performs administrator operations.

```sh
install -d -m 0700 "$HOME/.veyrnet-controller"
export VEYRNET_STATE_DIR="$HOME/.veyrnet-controller"
veyrnetd init --cidr 10.77.0.0/24
veyrnetd serve --listen :8443 --tls-cert /absolute/path/fullchain.pem --tls-key /absolute/path/privkey.pem
```

In a second shell as the same user, generate two independent enrollment keys. The command prints each token once. Use a private terminal and share each token only with its intended device.

```sh
export VEYRNET_STATE_DIR="$HOME/.veyrnet-controller"
veyrnetd auth-key create --ttl 15m
veyrnetd auth-key create --ttl 15m
```

See the [deployment guide](docs/deployment.md) for Compose, systemd, HTTPS, proxying and SQLite backup.

## Connect two nodes

1. Start the agent on both devices. For a foreground Linux trial, run `sudo veyrnet-agent` in a dedicated terminal. Add `--ca /path/to/ca.pem` when you use a private controller CA.
2. Run `up` on each device in an elevated shell. Replace the example endpoints with reachable numeric IPs and UDP ports. The CLI prompts for the enrollment key without echo. Automation can pass `--key-file` pointing to an owner-only file containing the token.
3. Run `veyrnetd nodes list`, substitute the immutable IDs below, and apply the saved policy with `veyrnetd policy apply --file policy.json`.
4. Run `veyrnet ping backup`, then inspect `veyrnet peers` for the WireGuard handshake and traffic counters.

```sh
# Workstation
veyrnet up --server https://vpn.example.com:8443 --name workstation --endpoint 192.0.2.10:51820

# Backup
veyrnet up --server https://vpn.example.com:8443 --name backup --endpoint 192.0.2.11:51820
```

```json
{
  "groups": {
    "workstations": ["<workstation-device-id>"],
    "servers": ["<backup-device-id>"]
  },
  "rules": [
    {"action": "allow", "source": "workstations", "destination": "servers"}
  ]
}
```

A NATed client can omit its endpoint and initiate to a peer with a reachable endpoint. Permit the configured WireGuard UDP port in the existing firewall of a reachable peer and forward the port where needed. Controller HTTPS connectivity does not establish UDP peer connectivity. Veyrnet installs IPv4 peer routes and leaves default gateways alone.

For automatic endpoint negotiation or TCP relay, follow [self-hosted connectivity setup](docs/connectivity.md). On Windows, choose the Desktop setup component and launch Veyrnet from Start. The desktop prompts for administrator approval to access the protected local agent pipe.

## Command reference

| Client command | Purpose |
| --- | --- |
| `up [--server URL] [--name LABEL] [--endpoint IP:PORT] [--key-file FILE]` | Enroll or resume and activate |
| `down` / `logout` | Stop the tunnel, retaining or deleting local identity respectively |
| `status` / `peers` / `ip` | Show connection state, authorized peers, or active mesh IP |
| `ping [--json] PEER` | Probe by immutable ID, IP, or unambiguous name |
| `doctor [--json]` | Check privileges, dependencies, TLS, controller and peer state |
| `netcheck` / `routes` / `relay status` | Check network prerequisites, show configured peer routes, or show the current relay session state |
| `version` / `help` | Show version or usage |

Client commands accept `--json` except help. Exit codes are 0 for success, 1 for operation failure, and 2 for flag parsing errors. `doctor` reports findings in output. Linux management uses a root-owned Unix socket. Windows uses a local SYSTEM/Administrators named pipe and checks the server process is elevated.

| Controller command | Purpose |
| --- | --- |
| `init` / `serve` / `status` | Initialize state, listen over HTTPS, or verify local database configuration |
| `nodes list` / `nodes inspect ID` | Inspect inventory |
| `nodes revoke ID` / `nodes remove ID` | Invalidate a credential or remove a revoked record |
| `auth-key create [--ttl 15m]` / `auth-key list` / `auth-key revoke ID` | Manage enrollment keys |
| `policy validate --file FILE` / `policy apply --file FILE` | Validate policy or apply it against enrolled IDs |
| `audit list [--limit N] [--before ID]` / `relays list` | Read administrative history or the controller's last relay configuration |
| `version` | Show version |

Place flags before positional arguments. Controller overrides include `VEYRNET_STATE_DIR`, `VEYRNET_CIDR`, `VEYRNET_LISTEN`, `VEYRNET_TLS_CERT`, `VEYRNET_TLS_KEY`, and `VEYRNET_LEASE_SECONDS`. Agent overrides are `VEYRNET_STATE_DIR`, `VEYRNET_CA`, `VEYRNET_PORT` (51820), and `VEYRNET_KEEPALIVE` (25 seconds). Client overrides include `VEYRNET_SERVER`, `VEYRNET_NAME` and `VEYRNET_ENDPOINT`. On Linux the agent and CLI must agree on the state path. Use one Windows agent per host. After `logout`, revoke the old device ID at the controller to invalidate its credentials.

## Troubleshooting and release status

- For TLS trust failures, set the agent's CA to the issuing CA. For a hostname mismatch, correct the URL or certificate.
- If the controller connects while the interface stays absent, use `doctor` to check WireGuard tools, privileges, routes and port availability.
- Heartbeat, WireGuard handshake, and ICMP reachability describe different events. A missing ICMP reply can indicate filtering or a connectivity issue.
- Choose an unused RFC1918 CIDR. The allocation cursor advances for each enrollment, including device replacements. Removed device addresses are unrecycled in this release.
- The [security model](SECURITY.md) and [threat model](docs/threat-model.md) describe lease expiry, revocation and crash behavior. Independent security review remains pending.

See the [release validation and upgrade guide](docs/validation.md) for identity-preserving upgrades, rollback and operator tests.

Copyright © 2026 Umut Şensöz. Released under [GNU AGPL-3.0](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md).

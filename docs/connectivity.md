# Self-hosted connectivity

Keep the same controller database, WireGuard key pair and mesh IP when enabling a different transport. Start by establishing a direct connection with two authorized devices and a deny-by-default device policy. Deploy the relay separately and use one controller signing key per trust domain.

## Controller and relay setup

Run the following commands on the controller as its service account. Use a DNS name with a matching TLS certificate. Run `init` only for a new controller.

```sh
STATE="$HOME/.veyrnet-controller"
veyrnetd init --state "$STATE" --cidr 10.77.0.0/24
veyrnet-relay keygen --state "$STATE"
veyrnetd serve --state "$STATE" --listen :8443 \
  --tls-cert /etc/veyrnet/tls/fullchain.pem --tls-key /etc/veyrnet/tls/privkey.pem \
  --relay-address relay.example.org:9443 --relay-key "$STATE/controller-relay.seed"
```

`keygen` prints a public verification key and creates a protected signing seed. Copy the public key to the relay. Keep the seed in the controller's protected state and include it in protected backups.

```sh
veyrnet-relay serve --listen :9443 --health-listen 127.0.0.1:8081 \
  --verify-key PUBLIC_KEY_PRINTED_BY_KEYGEN \
  --tls-cert /etc/veyrnet/relay-tls/fullchain.pem --tls-key /etc/veyrnet/relay-tls/privkey.pem
curl -fsS http://127.0.0.1:8081/healthz
```

The relay requires TLS 1.3 and the Veyrnet ALPN. A TCP proxy can pass the connection through on port 443. HTTP reverse proxies and HTTPS-only forward proxies require separate support. Leave the health endpoint on loopback. For native Linux service deployment, install the `relay` package component and set `VEYRNET_RELAY_LISTEN`, `VEYRNET_RELAY_VERIFY_KEY`, `VEYRNET_TLS_CERT` and `VEYRNET_TLS_KEY` in `/etc/veyrnet/relay.env`. Grant the relay service account access to its certificate key. Start it with `sudo systemctl enable --now veyrnet-relay`.

For Compose, initialize the existing `controller-state` volume first, then generate the seed using `docker compose run --rm --entrypoint /veyrnet-relay controller keygen --state /state`. Set `VEYRNET_RELAY_ADDRESS=relay.example.org:443` and `VEYRNET_RELAY_VERIFY_KEY` in the operator shell, place the relay PEM files under `relay-tls/` with UID 65532 access, then run `docker compose -f compose.yaml -f compose.relay.yaml up -d --build`.

## Agents and STUN

Run both agents with `--relay` for a relay-only test or `--ice` to prefer a reachable UDP path. Persist the options with `VEYRNET_RELAY=true` or `VEYRNET_ICE=true` in the Linux service environment. On Windows stop the installed agent before running a foreground agent under the same protected state. For a service, add the options to its administrator-managed configuration and restart it.

In an elevated PowerShell session, set the installed Windows service environment without changing its executable or CA arguments.

```powershell
$serviceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\VeyrNetAgent'
$existing = (Get-ItemProperty -LiteralPath $serviceKey -Name Environment -ErrorAction SilentlyContinue).Environment
$options = @($existing | Where-Object { $_ -notmatch '^VEYRNET_(ICE|RELAY|STUN)=' })
$options += 'VEYRNET_ICE=true', 'VEYRNET_STUN=stun:stun.example.org:3478'
New-ItemProperty -LiteralPath $serviceKey -Name Environment -PropertyType MultiString -Value $options -Force
Restart-Service VeyrNetAgent
```

```sh
# STUN machine, optional for same-LAN negotiation
veyrnet-relay stun --listen :3478

# On both client machines
sudo veyrnet-agent --ice --stun stun:stun.example.org:3478

# In a second elevated shell on each device, using separate keys
sudo veyrnet up --server https://vpn.example.org:8443 --name workstation
sudo veyrnet peers
```

Set `VEYRNET_STUN=stun:stun.example.org:3478` for a persistent agent. Use matching hostnames and a trusted CA for controller and relay. If necessary set `--ca /path/to/ca.pem` on each agent with the issuing CA certificates.

The controller distributes per-peer ICE credentials and candidate addresses through authenticated synchronization. STUN discovers the source address of the same ICE transport that carries data. The native WireGuard backend talks to an agent-owned loopback socket for each authorized peer. The loopback bridge sends each WireGuard datagram over the selected ICE connection or an established relay session. Both transports preserve WireGuard encryption and its peer authentication. The mesh MTU is 1280 when using managed connectivity.

On `veyrnet peers`, `direct` and `nat-direct` identify the selected UDP path, `relay` identifies the configured TLS path, and `offline` indicates an unavailable path or missing recent WireGuard handshake. ICE RTT is shown when the selected pair has a measured STUN round trip. Confirm application reachability with `veyrnet ping` and service traffic.

The controller accepts up to eight ICE peers per agent and keeps offers in memory. Restarting it clears pending negotiation until agents synchronize again. UDP-blocked or endpoint-dependent NATs may require the relay. Public IPv6 candidates depend on available interfaces and the configured STUN server, while private mesh addresses remain IPv4. The bundled STUN service implements single-endpoint Binding discovery. It does not implement RFC 5780 NAT classification. Keepalive, STUN and relay limits can affect convergence. TLS over TCP can introduce head-of-line delays and drops under load.

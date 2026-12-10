# Deployment

## HTTPS and reverse proxy

Use an issuing CA trusted by agents. Supply a PEM full certificate chain with `--tls-cert` and keep `--tls-key` readable only by the controller account. Set the agent's `--ca` to an administrator-controlled CA file for a private PKI. Restart the service after replacing certificate or CA files.

Expose the configured TCP HTTPS port to clients. For reverse proxying on the same host, bind the controller to `127.0.0.1:8443` and use the [NGINX TCP proxy example](../deployments/nginx/veyrnet.conf). The proxy passes TLS through to the controller. Rate limits use TCP source addresses, so clients behind the same proxy or NAT share a bucket. Administrative commands require local state access.

## Dedicated Linux services

Install the binaries in `/usr/local/bin` and copy the systemd files into `/etc/systemd/system`. Create an unprivileged local account and group named `veyrnetd` with disabled login. Give it read access to the controller's TLS chain and key under `/etc/veyrnet/tls`.

```sh
sudo install -o veyrnetd -g veyrnetd -m 0700 -d /var/lib/veyrnetd
sudo -u veyrnetd /usr/local/bin/veyrnetd init --state /var/lib/veyrnetd
sudo systemctl daemon-reload
sudo systemctl enable --now veyrnetd.service
sudo systemctl enable --now veyrnet-agent.service
```

Run administrative commands as `veyrnetd` with `--state /var/lib/veyrnetd` after the subcommand. For clients using a private CA, set `VEYRNET_CA=/etc/veyrnet/ca.pem` in `/etc/veyrnet/agent.env` before starting the agent.

## Docker Compose

Place `fullchain.pem` and `privkey.pem` under `tls/`. Give Docker container UID 65532 read and traversal access to these files, restricting key access from other host users.

```sh
docker compose build
docker compose run --rm controller init
docker compose up -d
docker compose exec controller /veyrnetd auth-key create --ttl 15m
docker compose exec -T controller /veyrnetd policy apply < policy.json
```

The image runs as UID 65532 without capabilities. A writable named volume retains SQLite state. The container has no WireGuard interfaces. Docker daemon access grants access to controller state.

## SQLite backup and restore

1. Stop the controller and administrative jobs. Copy the protected state directory, including any SQLite WAL and SHM sidecars. For an online snapshot, use SQLite's backup command with the controller owner's permissions. Store snapshots and TLS keys with restricted access and encryption.
2. Open a copy of the snapshot with `sqlite3` and run `PRAGMA integrity_check;`. Verify ownership and restrictive file permissions.
3. Stop the controller and restore the complete snapshot into an empty protected directory or volume. Keep database and sidecars from the same snapshot. Run `veyrnetd status --state PATH`.
4. Reconcile the restored inventory, policies and revocations before allowing agent traffic. Restoring an older snapshot can resurrect revoked credentials and single-use keys. If the history is unreliable, initialize fresh state and re-enroll. Check `/readyz` before restoring traffic.

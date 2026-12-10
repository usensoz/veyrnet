#!/usr/bin/env bash
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'Run as root on an isolated Linux test runner'; exit 1; }
for tool in ip wg ping curl jq openssl python3; do command -v "$tool" >/dev/null; done
bin=$(realpath "${1:-dist/linux-amd64}")
mode=${2:-direct}
[[ $mode == direct || $mode == relay || $mode == ice || $mode == nat ]]
tmp=$(mktemp -d /tmp/veyrnet-e2e.XXXXXX)
ctl="veyr-c-$$"
a="veyr-a-$$"
b="veyr-b-$$"
routers=()
pids=()
cleanup() {
  status=$?
  trap - EXIT
  if (( status != 0 )); then
    for ns in "$a" "$b"; do ip netns exec "$ns" wg show veyrnet0 2>/dev/null || true; done
    cat "$tmp"/*.log 2>/dev/null || true
  fi
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
  for ns in "$a" "$b" "$ctl" "${routers[@]}"; do ip netns del "$ns" 2>/dev/null || true; done
  rm -rf -- "$tmp"
  exit "$status"
}
trap cleanup EXIT
for ns in "$ctl" "$a" "$b"; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
ip -n "$ctl" link add br0 type bridge
ip -n "$ctl" addr add 192.0.2.1/24 dev br0
ip -n "$ctl" link set br0 up
for pair in "$a:2" "$b:3"; do
  ns=${pair%:*}
  host=${pair#*:}
  outer=$ns
  if [[ $mode == nat ]]; then
    outer="veyr-r$host-$$"
    routers+=("$outer")
    ip netns add "$outer"
    ip -n "$outer" link set lo up
  fi
  ip -n "$ctl" link add "v$host" type veth peer name eth0 netns "$outer"
  ip -n "$ctl" link set "v$host" master br0
  ip -n "$ctl" link set "v$host" up
  ip -n "$outer" addr add "192.0.2.$host/24" dev eth0
  ip -n "$outer" link set eth0 up
  if [[ $mode == nat ]]; then
    ip -n "$outer" link add lan type veth peer name eth0 netns "$ns"
    ip -n "$outer" addr add "172.2$host.10.1/24" dev lan
    ip -n "$outer" link set lan up
    ip -n "$ns" addr add "172.2$host.10.2/24" dev eth0
    ip -n "$ns" link set eth0 up
    ip -n "$ns" route add default via "172.2$host.10.1"
    ip netns exec "$outer" sysctl -qw net.ipv4.ip_forward=1
    ip netns exec "$outer" iptables -P FORWARD DROP
    ip netns exec "$outer" iptables -A FORWARD -i lan -o eth0 -j ACCEPT
    ip netns exec "$outer" iptables -A FORWARD -i eth0 -o lan -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ip netns exec "$outer" iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
  fi
done
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=veyrnet-test -addext subjectAltName=IP:192.0.2.1 \
  -keyout "$tmp/key" -out "$tmp/cert" >"$tmp/tls.log" 2>&1
ctl_cmd() { "$bin/veyrnetd" "$@" ; }
cli() {
  ns=$1
  action=$2
  shift 2
  ip netns exec "$ns" "$bin/veyrnet" "$action" --state "$tmp/$ns" "$@"
}
ctl_cmd init --state "$tmp/controller" >/dev/null
relay_args=()
agent_args=()
start_relay() {
  ip netns exec "$ctl" "$bin/veyrnet-relay" serve \
    --listen 192.0.2.1:9443 --health-listen 127.0.0.1:9081 \
    --verify-key "$verify_key" --tls-cert "$tmp/cert" --tls-key "$tmp/key" >>"$tmp/relay.log" 2>&1 &
  relay_pid=$!
  pids+=("$relay_pid")
}
if [[ $mode != direct ]]; then
  verify_key=$("$bin/veyrnet-relay" keygen --state "$tmp/controller")
  relay_args=(--relay-address 192.0.2.1:9443 --relay-key "$tmp/controller/controller-relay.seed")
  agent_args=(--relay)
  if [[ $mode == ice ]]; then agent_args=(--ice); fi
  if [[ $mode == nat ]]; then
    ip netns exec "$ctl" "$bin/veyrnet-relay" stun --listen 192.0.2.1:3478 >"$tmp/stun.log" 2>&1 &
    pids+=("$!")
    agent_args=(--ice --stun stun:192.0.2.1:3478)
  fi
  start_relay
fi
ip netns exec "$ctl" "$bin/veyrnetd" serve --state "$tmp/controller" \
  --listen 192.0.2.1:8443 --tls-cert "$tmp/cert" --tls-key "$tmp/key" --lease 10 "${relay_args[@]}" >"$tmp/controller.log" 2>&1 &
controller_pid=$!
pids+=("$controller_pid")
for i in {1..100}; do
  if ip netns exec "$a" curl -fsS --cacert "$tmp/cert" https://192.0.2.1:8443/readyz >/dev/null 2>&1; then break; fi
  sleep .1
done
ip netns exec "$a" curl -fsS --cacert "$tmp/cert" https://192.0.2.1:8443/readyz >/dev/null
for pair in "$a:2" "$b:3"; do
  ns=${pair%:*}
  host=${pair#*:}
  ip netns exec "$ns" "$bin/veyrnet-agent" --state "$tmp/$ns" --ca "$tmp/cert" "${agent_args[@]}" >"$tmp/$ns.log" 2>&1 &
  pids+=("$!")
  for i in {1..100}; do
    if cli "$ns" status --json >/dev/null 2>&1; then break; fi
    sleep .1
  done
  cli "$ns" status --json >/dev/null
  (umask 077; ctl_cmd auth-key create --state "$tmp/controller" | jq -r .token >"$tmp/$ns.key")
  endpoint_args=()
  if [[ $mode == direct ]]; then endpoint_args=(--endpoint "192.0.2.$host:51820"); fi
  cli "$ns" up --name "node$host" --server https://192.0.2.1:8443 \
    "${endpoint_args[@]}" --key-file "$tmp/$ns.key" >/dev/null
done
aip=$(cli "$a" ip)
bip=$(cli "$b" ip)
[[ $aip != "$bip" ]]
cli "$a" peers --json | jq -e '.peers == []' >/dev/null
nodes=$(ctl_cmd nodes list --state "$tmp/controller")
aid=$(jq -r '.[] | select(.name=="node2") | .id' <<<"$nodes")
bid=$(jq -r '.[] | select(.name=="node3") | .id' <<<"$nodes")
jq -n --arg a "$aid" --arg b "$bid" '{groups:{a:[$a],b:[$b]},rules:[{action:"allow",source:"a",destination:"b"}]}' >"$tmp/policy"
ctl_cmd policy apply --state "$tmp/controller" --file "$tmp/policy"
mkdir "$tmp/payload"
echo 'veyrnet encrypted payload' >"$tmp/payload/proof"
ip netns exec "$b" python3 -m http.server 8080 --bind "$bip" --directory "$tmp/payload" >"$tmp/http.log" 2>&1 &
pids+=("$!")
transfer() { ip netns exec "$a" curl -fsS --max-time 1 "http://$bip:8080/proof"; }
for i in {1..20}; do if transfer >/dev/null 2>&1; then break; fi; sleep .5; done
[[ $(transfer) == 'veyrnet encrypted payload' ]]
cli "$a" ping node3
cli "$a" peers --json | jq -e '.peers[0] | .handshake > 0 and .received_bytes > 0 and .sent_bytes > 0' >/dev/null
if [[ $mode == relay ]]; then
  cli "$a" peers --json | jq -e '.relay == "connected" and .peers[0].path == "relay"' >/dev/null
  ip netns exec "$a" wg show veyrnet0 endpoints | grep -Eq '127\.0\.0\.1:[1-9][0-9]*$'
  kill "$relay_pid"
  wait "$relay_pid"
  if transfer >/dev/null 2>&1; then echo 'traffic bypassed the relay'; exit 1; fi
  start_relay
  for i in {1..20}; do if transfer >/dev/null 2>&1; then break; fi; sleep .5; done
  [[ $(transfer) == 'veyrnet encrypted payload' ]]
fi
if [[ $mode == ice ]]; then
  selected_path() { cli "$a" peers --json | jq -e --arg path "$1" '.peers[0].path == $path' >/dev/null; }
  for i in {1..25}; do if selected_path direct; then break; fi; sleep 1; done
  selected_path direct
  [[ $(transfer) == 'veyrnet encrypted payload' ]]
  # Isolate the candidate transport without interrupting the loopback WireGuard proxy or HTTPS.
  ip netns exec "$a" iptables -A OUTPUT -o eth0 -p udp -j DROP
  for i in {1..25}; do if selected_path relay; then break; fi; sleep 1; done
  selected_path relay
  [[ $(transfer) == 'veyrnet encrypted payload' ]]
  ip netns exec "$a" iptables -D OUTPUT -o eth0 -p udp -j DROP
  for i in {1..55}; do if selected_path direct; then break; fi; sleep 1; done
  selected_path direct
  [[ $(transfer) == 'veyrnet encrypted payload' ]]
fi
if [[ $mode == nat ]]; then
  for i in {1..35}; do
    if cli "$a" peers --json | jq -e '.peers[0].path == "nat-direct"' >/dev/null; then break; fi
    sleep 1
  done
  cli "$a" peers --json | jq -e '.peers[0].path == "nat-direct"' >/dev/null
  kill "$relay_pid"
  wait "$relay_pid"
  [[ $(transfer) == 'veyrnet encrypted payload' ]]
fi
start=$SECONDS
ctl_cmd nodes revoke --state "$tmp/controller" "$bid"
while transfer >/dev/null 2>&1; do
  (( SECONDS-start < 15 )) || { echo 'revocation did not terminate traffic'; exit 1; }
  sleep .25
done
while ip -n "$b" link show veyrnet0 >/dev/null 2>&1; do
  (( SECONDS-start < 15 )) || { echo 'revoked node interface did not go down'; exit 1; }
  sleep .25
done
cli "$a" peers --json | jq -e '.peers == []' >/dev/null
kill "$controller_pid"
start=$SECONDS
while ip -n "$a" link show veyrnet0 >/dev/null 2>&1; do
  (( SECONDS-start < 15 )) || { echo 'offline authorization did not expire'; exit 1; }
  sleep .25
done
echo "Verified HTTPS enrollment, unique addresses, $mode WireGuard traffic, revocation and offline teardown."

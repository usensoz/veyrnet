#!/usr/bin/env bash
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'Run as root on an isolated Linux test runner'; exit 1; }
for tool in ip wg ping curl jq openssl python3; do command -v "$tool" >/dev/null; done
bin=$(realpath "${1:-dist/linux-amd64}")
tmp=$(mktemp -d /tmp/mf-e2e.XXXXXX)
ctl="mf-c-$$"
a="mf-a-$$"
b="mf-b-$$"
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
  for ns in "$a" "$b" "$ctl"; do ip netns del "$ns" 2>/dev/null || true; done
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
  ip -n "$ctl" link add "v$host" type veth peer name eth0 netns "$ns"
  ip -n "$ctl" link set "v$host" master br0
  ip -n "$ctl" link set "v$host" up
  ip -n "$ns" addr add "192.0.2.$host/24" dev eth0
  ip -n "$ns" link set eth0 up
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
ip netns exec "$ctl" "$bin/veyrnetd" serve --state "$tmp/controller" \
  --listen 192.0.2.1:8443 --tls-cert "$tmp/cert" --tls-key "$tmp/key" --lease 10 >"$tmp/controller.log" 2>&1 &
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
  ip netns exec "$ns" "$bin/veyrnet-agent" --state "$tmp/$ns" --ca "$tmp/cert" >"$tmp/$ns.log" 2>&1 &
  pids+=("$!")
  for i in {1..100}; do
    if cli "$ns" status --json >/dev/null 2>&1; then break; fi
    sleep .1
  done
  cli "$ns" status --json >/dev/null
  (umask 077; ctl_cmd auth-key create --state "$tmp/controller" | jq -r .token >"$tmp/$ns.key")
  cli "$ns" up --name "node$host" --server https://192.0.2.1:8443 \
    --endpoint "192.0.2.$host:51820" --key-file "$tmp/$ns.key" >/dev/null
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
for i in {1..15}; do if transfer >/dev/null 2>&1; then break; fi; sleep .5; done
[[ $(transfer) == 'veyrnet encrypted payload' ]]
cli "$a" ping node3
cli "$a" peers --json | jq -e '.peers[0] | .handshake > 0 and .received_bytes > 0 and .sent_bytes > 0' >/dev/null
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
echo 'Verified HTTPS enrollment, unique addresses, WireGuard traffic, revocation and offline teardown.'

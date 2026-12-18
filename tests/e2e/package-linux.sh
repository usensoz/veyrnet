#!/usr/bin/env bash
# Run only on a disposable systemd-capable CI runner.
set -euo pipefail
[[ $EUID == 0 ]]
archive=$(realpath "${1:?archive required}")
version=${2:?version required}
stage=$(mktemp -d)
cleanup() {
  for component in agent controller relay; do
    local unit=$component
    case "$component" in
      agent) unit=veyrnet-agent ;;
      controller) unit=veyrnetd ;;
      relay) unit=veyrnet-relay ;;
    esac
    if [[ -f /etc/systemd/system/$unit.service ]]; then
      bash "$stage/remove-linux.sh" "$component" || true
    fi
  done
  rm -rf -- "$stage"
}
for unit in veyrnet-agent veyrnetd veyrnet-relay; do
  [[ ! -e /etc/systemd/system/$unit.service ]]
done
trap cleanup EXIT
tar -xzf "$archive" -C "$stage"
bash "$stage/install-linux.sh" "$stage" agent
status() {
  for attempt in {1..20}; do
    if systemctl is-active --quiet veyrnet-agent &&
      /usr/local/bin/veyrnet status --json | jq -e '.authentication == "unenrolled"'; then
      return 0
    fi
    sleep 1
  done
  journalctl -u veyrnet-agent --no-pager -n 40 >&2
  return 1
}
status
/usr/local/bin/veyrnet version --json | jq -e --arg v "$version" '.version == $v'
marker=/var/lib/veyrnet/agent/tunnel-owner
owner=$(sha256sum "$marker")
bash "$stage/install-linux.sh" "$stage" agent
status
[[ $(sha256sum "$marker") == "$owner" ]]
bash "$stage/remove-linux.sh" agent
[[ ! -e /usr/local/bin/veyrnet ]]
[[ $(sha256sum "$marker") == "$owner" ]]
bash "$stage/install-linux.sh" "$stage" controller
runuser -u veyrnetd -- /usr/local/bin/veyrnetd init --state /var/lib/veyrnetd
runuser -u veyrnetd -- /usr/local/bin/veyrnetd status --state /var/lib/veyrnetd
bash "$stage/remove-linux.sh" controller
[[ -d /var/lib/veyrnetd ]]
bash "$stage/install-linux.sh" "$stage" relay
/usr/local/bin/veyrnet-relay version
bash "$stage/remove-linux.sh" relay
echo 'Linux package installation, in-place reinstall, CLI IPC, state retention and removal verified.'

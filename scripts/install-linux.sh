#!/usr/bin/env bash
set -euo pipefail

[[ $EUID == 0 ]] || { echo 'Run this installer as root.' >&2; exit 1; }
source_dir=${1:?usage: install-linux.sh PACKAGE_DIRECTORY agent|controller}
component=${2:?usage: install-linux.sh PACKAGE_DIRECTORY agent|controller}
case "$component" in
  agent)
    unit=veyrnet-agent
    binaries=(veyrnet veyrnet-agent)
    for tool in ip wg; do
      command -v "$tool" >/dev/null || { echo "Install iproute2 and wireguard-tools before proceeding (missing $tool)." >&2; exit 1; }
    done
    ;;
  controller)
    unit=veyrnetd
    binaries=(veyrnetd)
    ;;
  *) echo 'Select agent or controller.' >&2; exit 1 ;;
esac

command -v systemctl >/dev/null
if [[ -d "$source_dir/systemd" ]]; then
  units="$source_dir/systemd"
else
  units="$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../deployments/systemd"
fi
[[ -f "$units/$unit.service" ]]
for binary in "${binaries[@]}"; do [[ -x "$source_dir/$binary" ]]; done

if [[ "$component" == controller ]]; then
  if ! getent group veyrnetd >/dev/null; then groupadd --system veyrnetd; fi
  if ! id -u veyrnetd >/dev/null 2>&1; then
    useradd --system --gid veyrnetd --home-dir /var/lib/veyrnetd --shell /usr/sbin/nologin veyrnetd
  fi
  install -d -m 0700 -o veyrnetd -g veyrnetd /var/lib/veyrnetd
fi

for binary in "${binaries[@]}"; do
  stage=$(mktemp "/usr/local/bin/.$binary.XXXXXXXX")
  trap 'rm -f -- "$stage"' EXIT
  install -m 0755 -o root -g root "$source_dir/$binary" "$stage"
  mv -fT -- "$stage" "/usr/local/bin/$binary"
  trap - EXIT
done
install -m 0644 -o root -g root "$units/$unit.service" "/etc/systemd/system/$unit.service"
systemctl daemon-reload

if [[ "$component" == agent ]]; then
  systemctl enable "$unit"
  systemctl restart "$unit"
elif systemctl is-active --quiet "$unit"; then
  systemctl restart "$unit"
else
  echo 'Initialize the controller and configure TLS before running systemctl enable --now veyrnetd.'
fi

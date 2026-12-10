#!/usr/bin/env bash
set -euo pipefail

[[ $EUID == 0 ]] || { echo 'Run this uninstaller as root.' >&2; exit 1; }
case "${1:?usage: remove-linux.sh agent|controller}" in
  agent) unit=veyrnet-agent; binaries=(veyrnet veyrnet-agent) ;;
  controller) unit=veyrnetd; binaries=(veyrnetd) ;;
  *) echo 'Select agent or controller.' >&2; exit 1 ;;
esac

unitfile="/etc/systemd/system/$unit.service"
[[ -f "$unitfile" && ! -L "$unitfile" ]] ||
  { echo "Could not identify an installed $unit unit." >&2; exit 1; }
grep -qF "ExecStart=/usr/local/bin/$unit" "$unitfile" ||
  { echo "The installed $unit unit uses a custom executable." >&2; exit 1; }
systemctl disable --now "$unit"
rm -- "$unitfile"
for binary in "${binaries[@]}"; do rm -f -- "/usr/local/bin/$binary"; done
systemctl daemon-reload
echo 'Protected state and configuration remain available for reinstall and rollback.'

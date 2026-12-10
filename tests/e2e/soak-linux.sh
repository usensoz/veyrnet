#!/usr/bin/env bash
set -euo pipefail

binary_directory=${1:-dist/linux-amd64}
export VEYRNET_SOAK_SECONDS=${2:-60}
mode=${3:-relay}
exec bash "$(dirname "${BASH_SOURCE[0]}")/linux-netns.sh" "$binary_directory" "$mode"

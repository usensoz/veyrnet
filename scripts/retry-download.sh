#!/usr/bin/env bash
# Retry only dependency downloads. Keep Go checksum verification enabled.
set -euo pipefail
for attempt in 1 2 3 4; do
  if "$@"; then exit 0; fi
  if [[ $attempt == 4 ]]; then
    echo 'Dependency download failed after four attempts.' >&2
    exit 1
  fi
  echo "Download attempt $attempt failed; retrying in $((attempt * 5))s." >&2
  sleep "$((attempt * 5))"
done

#!/bin/bash
# Removes everything setup_lab.sh and impair.sh added, leaving the Mac as it was.
set -uo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
"$DIR/impair.sh" off || true

for a in 10.10.1.2 10.10.1.66 10.10.2.2; do
  if ifconfig lo0 | grep -q "inet $a "; then
    sudo ifconfig lo0 -alias "$a" && echo "removed $a"
  fi
done
echo "Loopback lab removed."

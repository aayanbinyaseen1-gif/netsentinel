#!/bin/bash
# Creates the isolated loopback lab: three extra addresses on the loopback interface (lo0).
#
#   10.10.1.2   normal client          10.10.1.66  attacker
#   10.10.2.2   lab server
#
# Traffic between these addresses never leaves this Mac: the loopback interface is
# internal and has no route to any real network. Needs administrator rights (sudo)
# because it changes an interface. Undo with:  ./lab/teardown_lab.sh
# The addresses also disappear by themselves when the Mac restarts.
set -euo pipefail

ADDRS=(10.10.1.2 10.10.1.66 10.10.2.2)

echo "Adding loopback lab addresses: ${ADDRS[*]}"
for a in "${ADDRS[@]}"; do
  if ifconfig lo0 | grep -q "inet $a "; then
    echo "  $a already present"
  else
    sudo ifconfig lo0 alias "$a" netmask 255.255.255.255
    echo "  added $a"
  fi
done
echo
ifconfig lo0 | grep "inet 10\.10\." || true
echo "Lab ready. Capture with:  python -m sensor --iface lo0 --bpf 'net 10.10.0.0/16'"

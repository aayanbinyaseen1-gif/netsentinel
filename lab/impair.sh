#!/bin/bash
# Adds delay, loss or a speed limit to the lab's test transfers, like Linux tc/netem.
# Uses dummynet, which is built into macOS (dnctl configures "pipes", pf sends packets into them).
#
#   ./lab/impair.sh healthy | bandwidth | delay | loss | congestion | off
#
# Only TCP traffic to/from the lab server's test port (10.10.2.2:5201) is affected.
# Our rules live in their own pf anchor "com.apple/netsentinel", which the default macOS
# pf.conf already includes, so your own firewall rules are not touched. "off" removes the
# rules and the pipes and releases our reference that kept pf enabled.
set -euo pipefail

ANCHOR="com.apple/netsentinel"
TOKEN_FILE="/tmp/netsentinel-pf.token"
mode="${1:-}"

rules() {
  cat <<EOF
dummynet out quick on lo0 proto tcp from 10.10.1.2 to 10.10.2.2 port 5201 pipe 1
dummynet out quick on lo0 proto tcp from 10.10.2.2 port 5201 to 10.10.1.2 pipe 2
EOF
}

pipes() {   # $1 = settings for the data direction, $2 = for the ACK direction
  sudo dnctl pipe 1 config $1
  sudo dnctl pipe 2 config $2
}

off() {
  sudo pfctl -a "$ANCHOR" -F all 2>/dev/null || true
  sudo dnctl pipe delete 1 2 2>/dev/null || true   # only our own pipes
  if [ -f "$TOKEN_FILE" ]; then
    sudo pfctl -X "$(cat "$TOKEN_FILE")" 2>/dev/null || true
    rm -f "$TOKEN_FILE"
  fi
  echo "Impairment removed."
}

on() {
  rules | sudo pfctl -a "$ANCHOR" -f - 2>/dev/null
  if [ ! -f "$TOKEN_FILE" ]; then
    # -E enables pf with a reference token, so "off" only undoes our own enable
    sudo pfctl -E 2>&1 | awk '/Token/ {print $NF}' > "$TOKEN_FILE" || true
  fi
}

case "$mode" in
  healthy)    on; pipes "bw 50Mbit/s queue 50"                 "bw 0";            echo "Healthy: a clean 50 Mbit/s link" ;;
  bandwidth)  on; pipes "bw 3Mbit/s queue 10"                  "bw 0";            echo "Bandwidth limit: 3 Mbit/s" ;;
  delay)      on; pipes "delay 75"                             "delay 75";        echo "High delay: +150 ms round trip" ;;
  loss)       on; pipes "plr 0.03"                             "bw 0";            echo "Random loss: 3 % of data packets dropped" ;;
  congestion) on; pipes "bw 3Mbit/s delay 40 queue 100"        "delay 40";        echo "Congestion: 3 Mbit/s with a long queue" ;;
  off)        off ;;
  *) echo "usage: $0 healthy|bandwidth|delay|loss|congestion|off"; exit 1 ;;
esac

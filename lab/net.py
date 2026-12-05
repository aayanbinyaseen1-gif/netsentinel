"""Where the live loopback lab lives on each operating system.

macOS   three alias addresses 10.10.x.x added to lo0 by setup_lab.sh
Windows 127.10.x.x on Npcap's loopback device: every 127.x.x.x address already works, no setup
Linux   127.10.x.x on lo

Either way the traffic never leaves the computer.
"""
import sys

if sys.platform == "darwin":
    PREFIX, IFACE = "10.10", "lo0"
    SETUP_HINT = "Run ./lab/setup_lab.sh in a terminal first."
elif sys.platform == "win32":
    PREFIX, IFACE = "127.10", r"\Device\NPF_Loopback"
    SETUP_HINT = "Install Npcap from https://npcap.com, then restart the dashboard."
else:
    PREFIX, IFACE = "127.10", "lo"
    SETUP_HINT = "Check that the loopback interface is up."

CLIENT, ATTACKER, SERVER = f"{PREFIX}.1.2", f"{PREFIX}.1.66", f"{PREFIX}.2.2"
NET = f"{PREFIX}.0.0/16"
BPF = f"net {NET}"

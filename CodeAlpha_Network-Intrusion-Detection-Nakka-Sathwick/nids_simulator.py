## 🧠 nids_simulator.py

# 🛡️ CodeAlpha Task 4 - Network Intrusion Detection System (Simple)
# Author: Nakka Sathwick

import   matplotlib.pyplot as plt
from collections import Counter

# Simulated network traffic logs
traffic_data = [
    {"source": "192.168.1.5", "destination": "192.168.1.1", "protocol": "ICMP", "message": "ping"},
    {"source": "192.168.1.5", "destination": "192.168.1.1", "protocol": "ICMP", "message": "ping"},
    {"source": "192.168.1.10", "destination": "192.168.1.1", "protocol": "TCP", "port": 22},
    {"source": "192.168.1.10", "destination": "192.168.1.1", "protocol": "TCP", "port": 23},
    {"source": "192.168.1.10", "destination": "192.168.1.1", "protocol": "TCP", "port": 80},
    {"source": "10.0.0.7", "destination": "192.168.1.1", "protocol": "HTTP", "message": "GET /malware.html"},
]

alerts = []

# Simple detection logic
for packet in traffic_data:
    if packet.get("protocol") == "ICMP":
        alerts.append("Ping Flood")
        print(f"[ALERT] Ping flood detected from {packet['source']}")

    elif packet.get("protocol") == "TCP" and packet.get("port") in [22, 23, 80]:
        alerts.append("Port Scan")
        print(f"[ALERT] Port scan detected from {packet['source']} on port {packet['port']}")

    elif packet.get("protocol") == "HTTP" and "malware" in packet.get("message", "").lower():
        alerts.append("Suspicious HTTP")
        print(f"[ALERT] Suspicious HTTP request detected from {packet['source']}")

# Summary visualization
if alerts:
    counts = Counter(alerts)
    plt.bar(counts.keys(), counts.values(), color="orange")
    plt.title("Detected Network Intrusions - Nakka Sathwick")
    plt.xlabel("Type of Attack")
    plt.ylabel("Number of Alerts")
    plt.grid(True)
    plt.show()
else:
    print("No suspicious activity detected.")
